package change

import (
	"go/scanner"
	"go/token"
	"os"
	"path"
	"strconv"
	"strings"
)

// mentions records which packages spell an element of a path, a file name or
// a directory name, in a string of their source: in their test files, and in
// the rest.
//
// The import graph says which code a package is built from and nothing about
// which files it opens. A test that reads "../../VERSION", walks
// "../migrations" or runs "go run ../cmd/hello" depends on something no
// import names, and the one trace it leaves in the source is the path it
// spells. Reading that trace is not an analysis: a path put together from a
// variable or an environment setting is not found, and a string that happens
// to be a directory's name is. It is used to choose more tests, which costs a
// run.
type mentions struct {
	tests map[string]map[string]spelling
	code  map[string]map[string]spelling
}

// spelling is how plainly a source wrote an element, weakest first.
type spelling uint8

const (
	// asWord is an element somewhere in a string: "psql --file=tables.sql".
	// It is enough for the name of a file, which is rarely a word of anything
	// else.
	asWord spelling = iota + 1
	// inPath is an element of a path, or a string that is nothing else, which
	// is how an argument of filepath.Join is written. The name of a directory
	// has to be written this way: "schema" in a sentence reads no file.
	inPath
	// endsPath is the last element of a path, "../cmd/hello". A program is
	// looked for this way: its directory's name alone is too common a string.
	endsPath
)

// written returns the packages on one side that spelled an element at least as
// plainly as asked.
func written(side map[string]map[string]spelling, element string, least spelling) map[string]bool {
	out := map[string]bool{}
	for pkgPath, how := range side[element] {
		if how >= least {
			out[pkgPath] = true
		}
	}
	return out
}

// mentionsOf scans every Go file of the module for the given elements. A file
// that cannot be read or does not scan mentions nothing.
func (g PackageGraph) mentionsOf(elements map[string]bool) mentions {
	out := mentions{tests: map[string]map[string]spelling{}, code: map[string]map[string]spelling{}}
	if len(elements) == 0 {
		return out
	}
	for pkgPath, pkg := range g.packages {
		for _, file := range pkg.GoFiles {
			src, err := os.ReadFile(file)
			if err != nil {
				continue
			}
			into := out.code
			if strings.HasSuffix(file, "_test.go") {
				into = out.tests
			}
			for element, how := range spelled(src, elements) {
				if into[element] == nil {
					into[element] = map[string]spelling{}
				}
				into[element][pkgPath] = max(into[element][pkgPath], how)
			}
		}
	}
	return out
}

// spelled returns the elements among the given ones that one source file
// spells in a string outside its import declarations, each with the plainest
// way it wrote it. An import path names a package, and its elements are the
// names of every directory of the module.
func spelled(src []byte, elements map[string]bool) map[string]spelling {
	found := map[string]spelling{}
	fset := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fset.AddFile("", fset.Base(), len(src)), src, nil, 0)
	importing, grouped := false, false
	for {
		_, tok, lit := s.Scan()
		switch tok {
		case token.EOF:
			return found
		case token.IMPORT:
			importing, grouped = true, false
		case token.LPAREN:
			grouped = grouped || importing
		case token.RPAREN:
			if importing && grouped {
				importing, grouped = false, false
			}
		case token.SEMICOLON:
			if importing && !grouped {
				importing = false
			}
		case token.STRING:
			if importing {
				continue
			}
			text, err := strconv.Unquote(lit)
			if err != nil {
				continue
			}
			spelledIn(text, elements, found)
		default:
		}
	}
}

// spelledIn reads one string. It is first cut where a command line or a
// pattern would cut it, and each piece is then read as a path.
func spelledIn(text string, elements map[string]bool, found map[string]spelling) {
	for word := range strings.FieldsFuncSeq(text, separates) {
		isPath := strings.ContainsAny(word, `/\`)
		parts := strings.FieldsFunc(word, func(r rune) bool { return r == '/' || r == '\\' })
		for i, part := range parts {
			if !elements[part] {
				continue
			}
			how := asWord
			switch last := i == len(parts)-1; {
			case last && (isPath || part == ".."):
				how = endsPath
			case isPath || word == text:
				how = inPath
			}
			found[part] = max(found[part], how)
		}
	}
}

// separates reports a character a path is written beside when a string is a
// command line or a pattern rather than the path alone.
func separates(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '"', '\'', '`', '=', ':', ',', ';', '(', ')':
		return true
	}
	return false
}

// elementsOf returns what a test or the code would have to spell to reach a
// file: its name, and the name of each directory on its path. The module root
// and testdata are left out, since every path has the first and the second is
// placed by where it is.
func elementsOf(rel string) []string {
	out := []string{path.Base(rel)}
	for dir := range strings.SplitSeq(path.Dir(rel), "/") {
		if dir != "." && dir != "" && dir != "testdata" && dir != ".." {
			out = append(out, dir)
		}
	}
	return out
}
