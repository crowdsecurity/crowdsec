package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// BotAuthKey is one public key fetched from a BotAuthDirectory.
type BotAuthKey struct {
	ent.Schema
}

func (BotAuthKey) Fields() []ent.Field {
	return []ent.Field{
		field.Int("directory_id"),
		field.String("thumbprint"),
		field.Text("jwk"),
		// Raw JWK NumericDate, never converted: some directories publish milliseconds,
		// which would not fit a DATETIME column.
		field.Int64("nbf").Nillable().Optional(),
		field.Int64("exp").Nillable().Optional(),
		field.Bool("directory_signed"),
		field.Bool("supported"),
	}
}

func (BotAuthKey) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("directory_id", "thumbprint").Unique(),
	}
}

func (BotAuthKey) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("directory", BotAuthDirectory.Type).
			Ref("keys").
			Field("directory_id").
			Unique().
			Required(),
	}
}
