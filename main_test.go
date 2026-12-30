package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/jmoiron/sqlx"
	"github.com/rs/xid"
)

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

func TestOpenCount(t *testing.T) {
	srv := newTestServer(t)
	other := httptest.NewServer(newRouter())
	defer other.Close()
	path := "/" + create(t, srv, "hello") + ".txt"

	const never = "never been opened"
	if _, body := get(t, srv.URL+path); !strings.Contains(body, never) || strings.Contains(body, "wrong password") {
		t.Errorf("new message: %q", body)
	}

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			resp, err := http.PostForm(srv.URL+path, pass(testPassword))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		})
	}
	wg.Wait()
	post(t, srv.URL+path, pass(strings.ToUpper(testPassword)))

	for _, base := range []string{srv.URL, other.URL} {
		_, body := get(t, base+path)
		if !strings.Contains(body, "opened for 20 time(s)") || !strings.Contains(body, "1 attempt(s) with a wrong password") {
			t.Errorf("after 20 opens and 1 wrong password: %q", body)
		}
	}

	if resp, body := post(t, srv.URL+path+"/delete", pass(testPassword)); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: status %d, body %q", resp.StatusCode, body)
	}
	for _, p := range []string{path, "/nosuchmessage.txt"} {
		resp, body := get(t, srv.URL+p)
		if resp.StatusCode != http.StatusNotFound || strings.Contains(body, never) || !strings.Contains(body, "no message at this link") {
			t.Errorf("%s: status %d, body %q", p, resp.StatusCode, body)
		}
	}

	db.MustExec("DROP TABLE files")
	if resp, body := get(t, srv.URL+path); resp.StatusCode != http.StatusInternalServerError || strings.Contains(body, never) {
		t.Errorf("database error: status %d, body %q", resp.StatusCode, body)
	}
}

func TestOpenIsNotShownUnlessRecorded(t *testing.T) {
	srv := newTestServer(t)
	link := srv.URL + "/" + create(t, srv, "hello") + ".txt"
	db.MustExec("ALTER TABLE files ADD CHECK (openned = 0)")

	if resp, body := post(t, link, pass(testPassword)); resp.StatusCode != http.StatusInternalServerError || strings.Contains(body, "hello") {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
}

func TestSchemaUpgradesExistingTable(t *testing.T) {
	srv := newTestServer(t)
	path := "/" + create(t, srv, "hello") + ".txt"
	db.MustExec("ALTER TABLE files DROP COLUMN failed_attempts")
	db.MustExec(schema)
	db.MustExec(schema)

	if resp, body := get(t, srv.URL+path); resp.StatusCode != http.StatusOK {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}
}

func TestMessageIsServedAsPlainText(t *testing.T) {
	srv := newTestServer(t)
	const msg = "<script>alert(1)</script> سلام"
	resp, body := post(t, srv.URL+"/"+create(t, srv, msg)+".txt", pass(testPassword))
	if body != msg {
		t.Errorf("body %q", body)
	}
	for name, want := range map[string]string{
		"Content-Type":            "text/plain; charset=utf-8",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Cache-Control":           "no-store",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestCreateReportsFailure(t *testing.T) {
	srv := newTestServer(t)

	for name, body := range map[string]string{
		"empty data":     "data=&password=" + testPassword,
		"short password": "data=x&password=short",
		"malformed data": "data=100%&password=" + testPassword,
	} {
		resp, err := http.Post(srv.URL+"/", "application/x-www-form-urlencoded", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if out := readBody(t, resp); resp.StatusCode != http.StatusBadRequest || strings.Contains(out, "href") {
			t.Errorf("%s: status %d, body %q", name, resp.StatusCode, out)
		}
	}

	db.MustExec("DROP TABLE files")
	resp, body := post(t, srv.URL+"/", url.Values{"data": {"x"}, "password": {testPassword}})
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(body, "href") {
		t.Errorf("failed insert: status %d, body %q", resp.StatusCode, body)
	}
}

func TestOldAndSwappedMessages(t *testing.T) {
	srv := newTestServer(t)
	db.MustExec("INSERT INTO files (id, content) VALUES ('legacy', $1)", legacyBlob(t, testPassword, nil, []byte("old message")))
	if resp, body := post(t, srv.URL+"/legacy.txt", pass(testPassword)); resp.StatusCode != http.StatusOK || body != "old message" {
		t.Errorf("legacy message: status %d, body %q", resp.StatusCode, body)
	}

	a, b := create(t, srv, "one"), create(t, srv, "two")
	db.MustExec("UPDATE files SET content=(SELECT content FROM files WHERE id=$1) WHERE id=$2", b, a)
	if resp, body := post(t, srv.URL+"/"+a+".txt", pass(testPassword)); resp.StatusCode != http.StatusForbidden {
		t.Errorf("swapped message: status %d, body %q", resp.StatusCode, body)
	}
}
