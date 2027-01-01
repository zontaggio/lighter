package app

import (
	"fmt"

	"github.com/zontaggio/lighter/internal/valid"
)

// Problem ends a request with a status and a message for the user. Code below the HTTP layer panics with it, or
// returns it as an error.
type Problem struct {
	Status int
	Body   map[string]any
}

func (p *Problem) Error() string { return fmt.Sprint(p.Body["message"]) }

func Fail(status int, message string) *Problem {
	return &Problem{status, map[string]any{"message": message}}
}

// Invalid is the 422 answer for one field.
func Invalid(field, message string) *Problem { return InvalidAll(valid.Errors{field: {message}}) }

func InvalidAll(errs valid.Errors) *Problem {
	return &Problem{422, map[string]any{"message": "Validation failed.", "errors": errs}}
}
