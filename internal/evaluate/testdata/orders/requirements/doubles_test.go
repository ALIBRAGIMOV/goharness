package orders_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"strings"
	"sync"
)

// scripted is a transport that answers each request from a list: a status
// code, or an error for a failure below HTTP. It is the controlled double for
// everything a network can do to a client, and it records what it was asked.
type scripted struct {
	mu       sync.Mutex
	answers  []any
	requests int
	onFirst  func()
}

var errConnection = errors.New("connection reset by peer")

func (s *scripted) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	n := s.requests
	s.requests++
	s.mu.Unlock()
	if n == 0 && s.onFirst != nil {
		defer s.onFirst()
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	answer := s.answers[min(n, len(s.answers)-1)]
	if err, failed := answer.(error); failed {
		return nil, err
	}
	code, _ := answer.(int)
	return &http.Response{
		StatusCode: code, Status: http.StatusText(code),
		Body: http.NoBody, Header: http.Header{}, Request: req,
	}, nil
}

func (s *scripted) seen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// store is a database/sql driver that records what a transaction did and
// fails where it is told to: on the nth statement, or on commit.
type store struct {
	mu         sync.Mutex
	failExec   int
	failCommit bool
	statements []string
	committed  []string
	rolledBack int
}

var errStore = errors.New("store unavailable")

func (s *store) Open(string) (driver.Conn, error) { return &conn{store: s}, nil }

type conn struct {
	store   *store
	pending []string
}

func (c *conn) Prepare(query string) (driver.Stmt, error) { return &stmt{conn: c, query: query}, nil }
func (c *conn) Close() error                              { return nil }
func (c *conn) Begin() (driver.Tx, error)                 { c.pending = nil; return c, nil }

func (c *conn) Commit() error {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	if c.store.failCommit {
		return errStore
	}
	c.store.committed = append(c.store.committed, c.pending...)
	return nil
}

func (c *conn) Rollback() error {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	c.store.rolledBack++
	c.pending = nil
	return nil
}

type stmt struct {
	conn  *conn
	query string
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return -1 }
func (s *stmt) Query([]driver.Value) (driver.Rows, error) {
	return nil, errors.New("the store answers no queries")
}

func (s *stmt) Exec([]driver.Value) (driver.Result, error) {
	st := s.conn.store
	st.mu.Lock()
	defer st.mu.Unlock()
	st.statements = append(st.statements, s.query)
	if st.failExec == len(st.statements) {
		return nil, errStore
	}
	s.conn.pending = append(s.conn.pending, s.query)
	return driver.RowsAffected(1), nil
}

// openStore registers one store under a name of its own and opens it.
func openStore(name string, s *store) *sql.DB {
	sql.Register(name, s)
	db, err := sql.Open(name, "")
	if err != nil {
		panic(err)
	}
	return db
}

func joined(items []string) string { return strings.Join(items, ",") }

var background = context.Background()
