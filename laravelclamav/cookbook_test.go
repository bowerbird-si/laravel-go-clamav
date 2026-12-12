package laravelclamav_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
	"github.com/bowerbird-si/laravel-go-clamav/laravelclamav"
)

type cookbookInvoiceForm struct {
	Invoice *web.Upload `json:"invoice"`
}

func (f *cookbookInvoiceForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Invoice,
			rule.Bail,
			rule.Required,
			rule.File,
			rule.Mimes("pdf"),
			rule.Max(10*1024),
			laravelclamav.Rule().Message("The :attribute file did not pass antivirus screening."),
		),
	)
}

type cookbookAttachmentsForm struct {
	Attachments []*web.Upload `json:"attachments"`
}

func (f *cookbookAttachmentsForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Attachments, rule.Required, laravelclamav.Rule()),
	)
}

type cookbookDebugLogForm struct {
	LogFile *web.Upload `json:"log_file"`
}

func (f *cookbookDebugLogForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.LogFile, rule.Required, laravelclamav.Rule().PassOnError(true)),
	)
}

// TestCookbookRecipesCompileAndPass backs the snippets in docs/cookbook.md,
// docs/configuration.md, docs/testing.md, and docs/home.toml.
func TestCookbookRecipesCompileAndPass(t *testing.T) {
	t.Parallel()

	// Recipe 1 & 2 with fake.
	fake := clamavtest.New()
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelclamav.New(func(cfg *laravelclamav.Config) {
				cfg.SocketConnectTimeout = 3 * time.Second
				cfg.SocketReadTimeout = 20 * time.Second
				cfg.StreamMaxLength = 10 * 1024 * 1024
				cfg.Scanner = fake
			}),
		},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/invoices", func(r *web.Request) *web.Response {
					form, err := r.Validate[cookbookInvoiceForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(form.Invoice.Name)
				})
				route.Post("/attachments", func(r *web.Request) *web.Response {
					form, err := r.Validate[cookbookAttachmentsForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.JSON(map[string]int{"count": len(form.Attachments)})
				})
				route.Post("/debug-logs", func(r *web.Request) *web.Response {
					form, err := r.Validate[cookbookDebugLogForm]()
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(form.LogFile.Name)
				})
			},
		},
	})

	pdfBytes := []byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n")
	app.WithHeader("Accept", "application/json").Upload("/api/invoices", nil,
		webtest.File{Field: "invoice", Name: "inv.pdf", Content: pdfBytes},
	).AssertOK()

	fake.InfectedEICAR()
	res := app.WithHeader("Accept", "application/json").Upload("/api/invoices", nil,
		webtest.File{Field: "invoice", Name: "bad.pdf", Content: pdfBytes},
	)
	res.AssertStatus(http.StatusUnprocessableEntity)
	assertValidationError(t, res.Body, "invoice", "The invoice file did not pass antivirus screening.")

	fake.Clean()
	app.WithHeader("Accept", "application/json").Upload("/api/attachments", nil,
		webtest.File{Field: "attachments[0]", Name: "a.txt", Content: []byte("a")},
		webtest.File{Field: "attachments[1]", Name: "b.txt", Content: []byte("b")},
	).AssertOK().AssertJSONPath("count", float64(2))

	// Recipe 4: PassOnError(true) allows unreachable errors but rejects FOUND.
	fake.Unreachable()
	app.WithHeader("Accept", "application/json").Upload("/api/debug-logs", nil,
		webtest.File{Field: "log_file", Name: "app.log", Content: []byte("log")},
	).AssertOK()

	fake.InfectedEICAR()
	app.WithHeader("Accept", "application/json").Upload("/api/debug-logs", nil,
		webtest.File{Field: "log_file", Name: "app.log", Content: []byte("log")},
	).AssertStatus(http.StatusUnprocessableEntity)

	// Recipe 3: Direct core client health check + ScanFile.
	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		t.Fatalf("start mock: %v", err)
	}
	defer srv.Close()

	client, err := clamav.New(clamav.WithConfig(clamav.TCPConfig(srv.Addr())))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}
	ver, err := client.Version(context.Background())
	if err != nil || ver == "" {
		t.Fatalf("version: ver=%q err=%v", ver, err)
	}
	path := filepath.Join(t.TempDir(), "export.csv")
	if err := os.WriteFile(path, []byte("id,total\n1,42\n"), 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	scanRes, err := client.ScanFile(context.Background(), path)
	if err != nil || !scanRes.IsOK() {
		t.Fatalf("scan export: res=%+v err=%v", scanRes, err)
	}
}
