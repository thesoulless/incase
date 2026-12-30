package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/rs/xid"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
)

var (
	host, port, email, domain, certKey, cert, database_url string
	dev                                                    bool
	indexPage, deletePage                                  []byte
	decPageTmpl                                            *template.Template
	db                                                     *sqlx.DB

	//go:embed templates/*
	tmpl embed.FS

	schema = `CREATE TABLE IF NOT EXISTS files (
		id			varchar(255) PRIMARY KEY,
		content		bytea,
		openned		integer DEFAULT 0,
		created_at	timestamp with time zone,
		updated_at	timestamp with time zone
	);
	ALTER TABLE files ADD COLUMN IF NOT EXISTS failed_attempts integer NOT NULL DEFAULT 0;`
)

const (
	minPasswordLength = 12

	// cryptoTimeout covers waiting for a key derivation slot, and stays below
	// the server's WriteTimeout so the client still gets an answer.
	cryptoTimeout = 20 * time.Second
)

type RespError struct {
	Status bool
	Error  string
}

func main() {
	if err := run(); err != nil {
		slog.Error("failed to run the application", "error", err)
		os.Exit(1)
	}
}

func run() error {
	slog.Info("starting the application...")
	setupFlags()

	var err error
	db, err = sqlx.Open("pgx", database_url)
	if err != nil {
		slog.Error("failed connect to the db", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	err = db.Ping()
	if err != nil {
		return fmt.Errorf("failed to ping the db: %w", err)
	}

	db.MustExec(schema)

	loadHTMLTemplates()

	mux := newRouter()

	srv, err := setupServer(mux)
	if err != nil {
		return err
	}

	go func() {
		if dev {
			slog.Info("server starting", "path", fmt.Sprintf("http://%s:%s", host, port))
		}

		err = srv.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("failed to run server", "error", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	<-sigCh

	slog.Info("shutting down the server...")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()
	srv.Shutdown(ctx)

	return nil
}

func setupServer(mux http.Handler) (*http.Server, error) {
	srv := http.Server{
		Addr:              fmt.Sprintf("%s:%s", host, port),
		Handler:           mux,
		ReadTimeout:       time.Second * 60,
		ReadHeaderTimeout: time.Second * 30,
		WriteTimeout:      time.Second * 30,
		MaxHeaderBytes:    1 << 12,
	}

	if cert != "" && certKey != "" {
		cer, err := tls.LoadX509KeyPair(cert, certKey)
		if err != nil {
			slog.Error("tls.LoadX509KeyPair", "error", err)
			return nil, err
		}

		tlsConfig := &tls.Config{
			Certificates:     []tls.Certificate{cer},
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
		}
		srv.TLSConfig = tlsConfig
	}

	return &srv, nil
}

func newRouter() http.Handler {
	mux := chi.NewRouter()
	mux.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write(indexPage)
	})

	mux.Post("/", func(w http.ResponseWriter, r *http.Request) {
		// PostFormValue drops parse errors, which would store a cut-off message.
		err := r.ParseMultipartForm(10 << 20)
		if err != nil && !errors.Is(err, http.ErrNotMultipart) {
			http.Error(w, "could not read the form", http.StatusBadRequest)
			return
		}
		data := r.PostFormValue("data")
		password := r.PostFormValue("password")

		if data == "" {
			http.Error(w, "data must not be empty", http.StatusBadRequest)
			return
		}
		if utf8.RuneCountInString(password) < minPasswordLength {
			http.Error(w, fmt.Sprintf("password must be at least %d characters", minPasswordLength), http.StatusBadRequest)
			return
		}

		name := xid.New().String()

		cryptoCtx, cancelCrypto := context.WithTimeout(r.Context(), cryptoTimeout)
		defer cancelCrypto()

		encd, err := Encrypt(cryptoCtx, password, name, []byte(data))
		if err != nil {
			slog.Error("failed to encrypt", "error", err)
			http.Error(w, "something went wrong", http.StatusInternalServerError)
			return
		}

		ctx, cancel := context.WithTimeout(context.TODO(), time.Second*5)
		defer cancel()

		_, err = db.NamedExecContext(ctx, `INSERT INTO files (id, content, created_at) VALUES (:id, :content, NOW())`, map[string]interface{}{
			"id":      name,
			"content": encd,
		})
		if err != nil {
			slog.Error("failed to store the message", "error", err)
			http.Error(w, "the message was not saved, please try again", http.StatusInternalServerError)
			return
		}

		link := fmt.Sprintf("%s/%s.txt", domain, name)
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<a href="%s">%s</a>`, link, link)
	})

	mux.Get("/{file}.txt", func(w http.ResponseWriter, r *http.Request) {
		var stats struct {
			Openned        int
			FailedAttempts int `db:"failed_attempts"`
		}
		err := db.GetContext(r.Context(), &stats, "SELECT openned, failed_attempts FROM files WHERE id=$1", chi.URLParam(r, "file"))
		missing := errors.Is(err, sql.ErrNoRows)
		if err != nil && !missing {
			slog.Error("failed to read the open count", "error", err)
			http.Error(w, "something went wrong", http.StatusInternalServerError)
			return
		}

		visitText := "This data has never been opened."
		if stats.Openned > 0 {
			visitText = fmt.Sprintf("This data has been opened for %d time(s).", stats.Openned)
		}
		failedText := ""
		if stats.FailedAttempts > 0 {
			failedText = fmt.Sprintf("There have been %d attempt(s) with a wrong password.", stats.FailedAttempts)
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if missing {
			w.WriteHeader(http.StatusNotFound)
		}
		err = decPageTmpl.Execute(w, struct {
			Missing  bool
			Visit    string
			Failed   string
			BasePath string
		}{missing, visitText, failedText, r.URL.Path})
		if err != nil {
			slog.Error("failed to render the page", "error", err)
		}
	})

	mux.Post("/{file}.txt", func(w http.ResponseWriter, r *http.Request) {
		// @TODO: check the sumbit?
		pass := r.PostFormValue("password")
		file := chi.URLParam(r, "file")

		var content []byte
		err := db.Get(&content, "SELECT content FROM files WHERE id=$1", file)
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				slog.Error("failed to db.Get", "error", err)
			}
			// don't return 404
			http.Error(w, `{"message": "something went wrong"}`, http.StatusInternalServerError)
			return
		}

		cryptoCtx, cancelCrypto := context.WithTimeout(r.Context(), cryptoTimeout)
		defer cancelCrypto()

		res, err := Decrypt(cryptoCtx, pass, file, content)
		if err != nil {
			rejectPassword(r.Context(), w, file, err)
			return
		}

		// Shown only once the open is on record, so the count never understates.
		err = recordOpen(r.Context(), file)
		if err != nil {
			slog.Error("failed to record the open", "error", err)
			writeError(w, http.StatusInternalServerError, "something went wrong")
			return
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		w.Write(res)
	})

	mux.Get("/{file}.txt/delete", func(w http.ResponseWriter, r *http.Request) {
		w.Write(deletePage)
	})

	mux.Post("/{file}.txt/delete", func(w http.ResponseWriter, r *http.Request) {
		// @TODO: check the sumbit?
		pass := r.PostFormValue("password")
		file := chi.URLParam(r, "file")

		var content []byte
		err := db.Get(&content, "SELECT content FROM files WHERE id=$1", file)
		if err != nil {
			slog.Error("failed to db.Get", "error", err)
			http.Error(w, `{"message": "something went wrong"}`, http.StatusInternalServerError)
			return
		}

		cryptoCtx, cancelCrypto := context.WithTimeout(r.Context(), cryptoTimeout)
		defer cancelCrypto()

		_, err = Decrypt(cryptoCtx, pass, file, content)
		if err != nil {
			rejectPassword(r.Context(), w, file, err)
			return
		}

		// key is valid
		// delete the row
		ctx, cancel := context.WithTimeout(context.TODO(), time.Second*5)
		defer cancel()

		_, err = db.ExecContext(ctx, "DELETE FROM files WHERE id=$1", file)
		if err != nil {
			slog.Error("failed to db.ExecContext", "error", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"message": "success"}`))
	})

	return mux
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(RespError{Error: msg}); err != nil {
		slog.Error("failed to write the error response", "error", err)
	}
}

func rejectPassword(ctx context.Context, w http.ResponseWriter, file string, err error) {
	if !errors.Is(err, ErrDecrypt) {
		slog.Error("failed to decrypt", "error", err)
		writeError(w, http.StatusInternalServerError, "something went wrong")
		return
	}

	// WithoutCancel: hanging up early must not hide the attempt.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second*5)
	defer cancel()
	_, err = db.ExecContext(ctx, "UPDATE files SET failed_attempts=failed_attempts+1 WHERE id=$1", file)
	if err != nil {
		slog.Error("failed to record the failed attempt", "error", err)
	}
	writeError(w, http.StatusForbidden, "wrong password")
}

func recordOpen(ctx context.Context, file string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second*5)
	defer cancel()

	res, err := db.ExecContext(ctx, "UPDATE files SET openned=openned+1 WHERE id=$1", file)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func loadHTMLTemplates() {
	var err error
	indexPage, err = tmpl.ReadFile("templates/index.html")
	if err != nil {
		slog.Error("tmpl.ReadFile", "error", err)
		os.Exit(1)
	}

	decPage, err := tmpl.ReadFile("templates/decrypt.html")
	if err != nil {
		slog.Error("tmpl.ReadFile", "error", err)
		os.Exit(1)
	}

	decPageTmpl, err = template.New("decrypt").Parse(string(decPage))
	if err != nil {
		slog.Error("template.New", "error", err)
		os.Exit(1)
	}

	deletePage, err = tmpl.ReadFile("templates/delete.html")
	if err != nil {
		slog.Error("tmpl.ReadFile", "error", err)
		os.Exit(1)
	}
}

func setupFlags() {
	flag.BoolVar(&dev, "dev", true, "set true while in development")
	flag.StringVar(&host, "host", "localhost", "host to run the server")
	flag.StringVar(&port, "port", "80", "port to run the server")
	flag.StringVar(&email, "email", "", "email to be used by autocert")
	flag.StringVar(&domain, "domain", "http://127.0.0.1", "domain with schema (and port if needed) to be used for url generation")
	flag.StringVar(&database_url, "database-url", "", "database url")
	flag.StringVar(&certKey, "cert-key", "", "certificate key file")
	flag.StringVar(&cert, "cert", "", "certificate file")
	flag.Parse()

	var err error
	flag.VisitAll(func(f *flag.Flag) {
		name := strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if value, ok := os.LookupEnv(name); ok {
			err2 := flag.Set(f.Name, value)
			if err2 != nil {
				err = fmt.Errorf("failed setting flag from environment: %w", err2)
			}
		}
	})

	if err != nil {
		slog.Error("failed to load envs", "error", err)
	}

	if domain == "" {
		domain = fmt.Sprintf("http://%s:%s", host, port)
	}
}
