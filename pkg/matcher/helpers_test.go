package matcher_test

import "github.com/fatterdev/relando/pkg/matcher"

func cl(dim, op string, value any) matcher.Expr {
	return matcher.ClauseExpr(matcher.Clause{Dim: dim, Op: op, Value: value})
}

func all(children ...matcher.Expr) matcher.PredicateDoc {
	return matcher.AllOf(children...)
}

func anyOf(children ...matcher.Expr) matcher.PredicateDoc {
	return matcher.AnyOf(children...)
}

func not(child matcher.Expr) matcher.PredicateDoc {
	return matcher.NotOf(child)
}
