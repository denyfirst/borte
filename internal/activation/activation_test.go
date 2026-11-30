package activation

import (
	"errors"
	"reflect"
	"testing"
)

func env(pid, fds, names string) func(string) string {
	return func(k string) string {
		return map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": fds, "LISTEN_FDNAMES": names}[k]
	}
}

func TestActivationHandsOverOnlyTheNamedSockets(t *testing.T) {
	got, err := fdsByName(42, env("42", "2", "question:main"), []string{"main", "question"})
	if err != nil || !reflect.DeepEqual(got, map[string]int{"question": 3, "main": 4}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for name, c := range map[string]struct {
		env  func(string) string
		want []string
	}{
		"another process's sockets": {env("43", "2", "main:question"), []string{"main", "question"}},
		"no LISTEN_PID":             {env("", "2", "main:question"), []string{"main", "question"}},
		"a PID with a sign":         {env("+42", "2", "main:question"), []string{"main", "question"}},
		"a PID with a zero":         {env("042", "2", "main:question"), []string{"main", "question"}},
		"one socket missing":        {env("42", "1", "main"), []string{"main", "question"}},
		"one socket too many":       {env("42", "3", "main:question:extra"), []string{"main", "question"}},
		"a name passed twice":       {env("42", "2", "main:main"), []string{"main", "question"}},
		"an unknown name":           {env("42", "2", "main:web"), []string{"main", "question"}},
		"names and count disagree":  {env("42", "2", "main:question:x"), []string{"main", "question"}},
		"no names":                  {env("42", "2", ""), []string{"main", "question"}},
		"no count":                  {env("42", "", "main:question"), []string{"main", "question"}},
		"zero sockets":              {env("42", "0", ""), []string{"main", "question"}},
		"nothing asked for":         {env("42", "1", "main"), nil},
	} {
		if got, err := fdsByName(42, c.env, c.want); !errors.Is(err, ErrActivation) || got != nil {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
}
