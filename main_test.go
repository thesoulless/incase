package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jmoiron/sqlx"
	"github.com/rs/xid"
)

const testPassword = "abcdefghijklmnopqrstuvwxyz012345"

// newTestServer serves the app from its own throwaway schema in the database
// at TEST_DATABASE_URL.
func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	name := "test_" + xid.New().String()
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()

	db = sqlx.MustConnect("pgx", u.String())
	db.MustExec("CREATE SCHEMA " + name)
	t.Cleanup(func() {
		db.MustExec("DROP SCHEMA " + name + " CASCADE")
		db.Close()
	})
	db.MustExec(schema)
	loadHTMLTemplates()

	srv := httptest.NewServer(newRouter())
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, target string, form url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := http.PostForm(target, form)
	if err != nil {
		t.Fatal(err)
	}
	return resp, readBody(t, resp)
}

func get(t *testing.T, target string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	return resp, readBody(t, resp)
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var linkID = regexp.MustCompile(`/([0-9a-v]{20})\.txt"`)

func create(t *testing.T, srv *httptest.Server, data string) string {
	t.Helper()
	resp, body := post(t, srv.URL+"/", url.Values{"data": {data}, "password": {testPassword}})
	m := linkID.FindStringSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("create: status %d, body %q", resp.StatusCode, body)
	}
	return m[1]
}

func pass(p string) url.Values { return url.Values{"password": {p}} }

func TestWrongPasswordIsRejected(t *testing.T) {
	srv := newTestServer(t)
	link := srv.URL + "/" + create(t, srv, "hello") + ".txt"

	for _, target := range []string{link, link + "/delete"} {
		for _, p := range []string{"", "short", strings.ToUpper(testPassword)} {
			resp, body := post(t, target, pass(p))
			if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "hello") {
				t.Errorf("%s with %q: status %d, body %q", target, p, resp.StatusCode, body)
			}
		}
	}

	if resp, body := post(t, link, pass(testPassword)); resp.StatusCode != http.StatusOK || body != "hello" {
		t.Errorf("right password: status %d, body %q", resp.StatusCode, body)
	}
}
