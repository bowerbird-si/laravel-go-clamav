package laravelclamav_test

import (
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-clamav/laravelclamav"
)

type uploadDocument struct {
	Document *web.Upload `json:"document"`
}

func (f *uploadDocument) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Document, rule.Required, laravelclamav.Rule()),
	)
}

// Example demonstrates registering laravelclamav on a Laravel for Go
// application and validating an uploaded file with laravelclamav.Rule().
func Example() {
	_ = laravel.Options{
		Packages: []laravel.Package{laravelclamav.New()},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/documents", func(r *web.Request) *web.Response {
					form, err := r.Validate[uploadDocument]()
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(fmt.Sprintf("Accepted clean upload: %s", form.Document.Name))
				})
			},
		},
	}
}
