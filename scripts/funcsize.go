//go:build ignore

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func main() {
	module := os.Args[1]
	err := filepath.WalkDir(".", func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if file != "." && (name == "scripts" || name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		return scanFile(file, path.Join(module, filepath.ToSlash(filepath.Dir(file))))
	})
	if err != nil {
		log.Fatal(err)
	}
}

func scanFile(file, pkg string) error {
	positions := token.NewFileSet()
	parsed, err := parser.ParseFile(positions, file, nil, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	report := func(name string, body *ast.BlockStmt) {
		if body != nil && positions.PositionFor(body.Rbrace, false).Line-positions.PositionFor(body.Lbrace, false).Line+1 > 100 {
			fmt.Println(pkg, name)
		}
	}
	for _, decl := range parsed.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			name := decl.Name.Name
			if decl.Recv != nil {
				name = "(" + receiver(decl.Recv.List[0].Type) + ")." + name
			}
			report(name, decl.Body)
		case *ast.GenDecl:
			if decl.Tok != token.VAR {
				continue
			}
			for _, spec := range decl.Specs {
				values := spec.(*ast.ValueSpec)
				for i, value := range values.Values {
					if fn, ok := value.(*ast.FuncLit); ok {
						report(values.Names[i].Name, fn.Body)
					}
				}
			}
		}
	}
	return nil
}

func receiver(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.Ident:
		return expr.Name
	case *ast.StarExpr:
		return "*" + receiver(expr.X)
	case *ast.IndexExpr:
		return receiver(expr.X)
	case *ast.IndexListExpr:
		return receiver(expr.X)
	default:
		return "BADRECV"
	}
}
