package gocontract

// Contract test: KarryGo's REAL mediaclient (shared/go/mediaclient) against CF Media's compat layer.
import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"cosmicforge/logistics/shared/go/mediaclient"
)

func pngBytes(t *testing.T) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	img.Set(1, 1, color.RGBA{255, 0, 0, 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil { t.Fatal(err) }
	return b.Bytes()
}

func client(svc, tok string) *mediaclient.Client {
	return mediaclient.New(mediaclient.Config{BaseURL: os.Getenv("MEDIA_BASE"), ServiceName: svc, Token: tok})
}

func TestMediaclientContract(t *testing.T) {
	ctx := context.Background()
	dispatch := client("dispatch-delivery-service", os.Getenv("TOK_DISPATCH"))
	taxi := client("driver-taxi-service", os.Getenv("TOK_TAXI"))
	img := pngBytes(t)

	// Upload profile photo + a document
	photo, err := dispatch.Upload(ctx, mediaclient.UploadRequest{OwnerID: "driver_42", Purpose: "profile_photo", Filename: "me.png", ContentType: "image/png", Body: bytes.NewReader(img), Metadata: map[string]interface{}{"k": "v"}})
	if err != nil { t.Fatalf("upload photo: %v", err) }
	if photo.ID == "" || photo.Purpose != "profile_photo" || photo.SizeBytes != int64(len(img)) || photo.Status != "active" || photo.OwnerService != "dispatch-delivery-service" || photo.ContentType != "image/png" || photo.Metadata["k"] != "v" || photo.ChecksumSHA256 == "" || photo.CreatedAt.IsZero() {
		t.Fatalf("bad photo asset: %+v", photo)
	}
	if !strings.HasSuffix(photo.PublicURL, "/"+photo.ID+"/download") { t.Fatalf("photo url: %s", photo.PublicURL) }
	doc, err := dispatch.Upload(ctx, mediaclient.UploadRequest{OwnerID: "driver_42", Purpose: "document_file", Filename: "../../etc/lic ence.png", ContentType: "image/png", Body: bytes.NewReader(img)})
	if err != nil { t.Fatalf("upload doc: %v", err) }
	if doc.PublicURL != "/files/"+doc.ID+"/content" || doc.OriginalFilename != "lic-ence.png" { t.Fatalf("doc: url=%s name=%s", doc.PublicURL, doc.OriginalFilename) }

	// Validation errors come back as mediaclient.Error with the httpx envelope
	_, err = dispatch.Upload(ctx, mediaclient.UploadRequest{OwnerID: "driver_42", Purpose: "selfie", Filename: "x.png", Body: bytes.NewReader(img)})
	var me mediaclient.Error
	if !errors.As(err, &me) || me.StatusCode != 422 || me.Problem.Code != "validation_failed" { t.Fatalf("bad purpose: %v", err) }
	_, err = dispatch.Upload(ctx, mediaclient.UploadRequest{OwnerID: "a/b", Purpose: "profile_photo", Filename: "x.png", Body: bytes.NewReader(img)})
	if !errors.As(err, &me) || me.StatusCode != 422 { t.Fatalf("path owner: %v", err) }
	_, err = dispatch.Upload(ctx, mediaclient.UploadRequest{OwnerID: "d1", Purpose: "profile_photo", Filename: "x.png", ContentType: "image/png", Body: strings.NewReader("not an image at all")})
	if !errors.As(err, &me) || me.StatusCode != 422 { t.Fatalf("fake image: %v", err) }

	// GetByID / List
	got, err := dispatch.GetByID(ctx, photo.ID)
	if err != nil || got.ID != photo.ID || got.ChecksumSHA256 != photo.ChecksumSHA256 { t.Fatalf("get: %v %+v", err, got) }
	list, err := dispatch.List(ctx, mediaclient.ListFilter{OwnerID: "driver_42"})
	if err != nil || len(list) < 2 { t.Fatalf("list: %v n=%d", err, len(list)) }
	if list[0].ID != doc.ID { t.Fatalf("list not newest-first") }
	list, _ = dispatch.List(ctx, mediaclient.ListFilter{OwnerID: "driver_42", Purpose: "profile_photo"})
	if len(list) != 1 { t.Fatalf("purpose filter n=%d", len(list)) }

	// Isolation: another service cannot read or delete
	if _, err = taxi.GetByID(ctx, photo.ID); !errors.As(err, &me) || me.StatusCode != 403 { t.Fatalf("cross-service get: %v", err) }
	if err = taxi.Delete(ctx, photo.ID); !errors.As(err, &me) || me.StatusCode != 403 { t.Fatalf("cross-service delete: %v", err) }
	if l, _ := taxi.List(ctx, mediaclient.ListFilter{OwnerID: "driver_42"}); len(l) != 0 { t.Fatalf("cross list leak") }

	// Bad token
	if _, err = client("dispatch-delivery-service", "wrong").GetByID(ctx, photo.ID); !errors.As(err, &me) || me.StatusCode != 401 || me.Problem.Code != "unauthorized" { t.Fatalf("bad token: %v", err) }

	// Public download of profile photo (unauthenticated) returns the exact bytes inline
	base := strings.TrimSuffix(os.Getenv("MEDIA_BASE"), "/")
	resp, err := http.Get(base + "/api/v1/media-files/" + photo.ID + "/download")
	if err != nil { t.Fatal(err) }
	body, _ := io.ReadAll(resp.Body); resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(body, img) || resp.Header.Get("Content-Disposition") != "inline" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("public download: %d %s", resp.StatusCode, resp.Header)
	}
	// Document is NOT public
	resp, _ = http.Get(base + "/api/v1/media-files/" + doc.ID + "/download")
	if resp.StatusCode != 404 { t.Fatalf("doc public download should 404, got %d", resp.StatusCode) }
	resp.Body.Close()
	// Owner content of document (requires scan SAFE)
	req, _ := http.NewRequest("GET", base+"/api/v1/media-files/files/"+doc.ID+"/content", nil)
	req.Header.Set("X-Karrygo-Service", "dispatch-delivery-service"); req.Header.Set("Authorization", "Bearer "+os.Getenv("TOK_DISPATCH"))
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body); resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(body, img) || resp.Header.Get("Cache-Control") != "private, no-store" || resp.Header.Get("Content-Disposition") != "attachment" {
		t.Fatalf("owner content: %d %s", resp.StatusCode, body)
	}

	// Delete (tombstone) then 404
	if err = dispatch.Delete(ctx, doc.ID); err != nil { t.Fatalf("delete: %v", err) }
	if _, err = dispatch.GetByID(ctx, doc.ID); !errors.As(err, &me) || me.StatusCode != 404 { t.Fatalf("after delete: %v", err) }
	if err = dispatch.Delete(ctx, photo.ID); err != nil { t.Fatalf("delete photo: %v", err) }
	
}
