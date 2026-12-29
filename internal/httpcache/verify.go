package httpcache

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"fairway/internal/challenge"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func decoded(src io.Reader, enc string) (io.Reader, func(), error) {
	done := func() {}
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		return src, done, nil
	case "gzip", "x-gzip":
		z, err := gzip.NewReader(src)
		if err != nil {
			return nil, done, err
		}
		return z, func() { z.Close() }, nil
	case "deflate":
		z, err := zlib.NewReader(src)
		if err != nil {
			return nil, done, err
		}
		return z, func() { z.Close() }, nil
	case "br":
		return brotli.NewReader(src), done, nil
	case "zstd":
		z, err := zstd.NewReader(src, zstd.WithDecoderMaxMemory(64<<20), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, done, err
		}
		return z, z.Close, nil
	}
	return nil, done, errors.New("unsupported encoding")
}

func (s *Store) verify(w *recording) error {
	f, err := s.root.Open(w.tmp)
	if err != nil {
		return errors.New("disk error")
	}
	defer f.Close()
	sum := sha256.New()
	r, done, err := decoded(io.TeeReader(f, sum), strings.Join(w.headers.Values("Content-Encoding"), ","))
	if err != nil {
		return errors.New("invalid or unsupported encoding")
	}
	defer done()
	prefix, err := io.ReadAll(io.LimitReader(r, challenge.PrefixSize))
	if err != nil || len(prefix) == 0 {
		return errors.New("empty or damaged content")
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(w.headers.Get("Content-Type"), ";")[0]))
	rest := &io.LimitedReader{R: r, N: w.limit + 1}
	if ct == "application/json" || strings.HasSuffix(ct, "+json") {
		if err := checkJSON(io.MultiReader(bytes.NewReader(prefix), rest)); err != nil {
			return err
		}
	} else if _, err = io.Copy(io.Discard, rest); err != nil {
		return errors.New("damaged content")
	}
	n := w.limit + 1 - rest.N
	if n+int64(len(prefix)) > w.limit {
		return errors.New("damaged or oversized content")
	}
	if challenge.Detect(http.StatusOK, w.headers, prefix, n == 0) != "" {
		return errors.New("challenge")
	}
	if n == 0 && strings.HasPrefix(ct, "text/") && len(bytes.TrimSpace(prefix)) == 0 {
		return errors.New("empty text")
	}
	w.entry.Digest = fmt.Sprintf("%x", sum.Sum(nil))
	return nil
}

// Validate one JSON document without materializing large nested payloads.
// Only explicit top-level failure markers are interpreted as application errors.
func checkJSON(r io.Reader) error {
	bad := errors.New("invalid JSON")
	failure := errors.New("API error")
	d := jsontext.NewDecoder(r)
	if d.PeekKind() != '{' {
		if d.SkipValue() != nil {
			return bad
		}
	} else {
		if _, err := d.ReadToken(); err != nil {
			return bad
		}
		for d.PeekKind() != '}' {
			key, err := d.ReadToken()
			if err != nil || key.Kind() != '"' {
				return bad
			}
			switch key.String() {
			case "error", "errors":
				token, err := d.ReadToken()
				if err != nil {
					return bad
				}
				switch token.Kind() {
				case 'n', 'f':
				case '[':
					if d.PeekKind() != ']' {
						return failure
					}
					if _, err = d.ReadToken(); err != nil {
						return bad
					}
				case '{':
					if d.PeekKind() != '}' {
						return failure
					}
					if _, err = d.ReadToken(); err != nil {
						return bad
					}
				case '"':
					if token.String() != "" {
						return failure
					}
				case '0':
					if token.String() != "0" {
						return failure
					}
				default:
					return failure
				}
				continue
			case "success", "ok":
				if d.PeekKind() == 'f' {
					return failure
				}
			}
			if d.SkipValue() != nil {
				return bad
			}
		}
		if _, err := d.ReadToken(); err != nil {
			return bad
		}
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return bad
	}
	return nil
}
