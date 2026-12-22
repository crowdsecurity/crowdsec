package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// BotAuthDirectory is a Web Bot Auth key directory registered by an admin.
type BotAuthDirectory struct {
	ent.Schema
}

func (BotAuthDirectory) Fields() []ent.Field {
	return []ent.Field{
		field.Time("created_at").
			Default(UtcNow).
			Immutable(),
		field.Time("updated_at").
			Default(UtcNow).
			UpdateDefault(UtcNow),
		field.String("name"),
		// Normalized by the caller: the uniqueness check relies on it.
		field.String("url"),
		field.JSON("labels", []string{}).Optional(),
		field.Text("description").Optional(),
		field.String("origin").Default("cscli"),
		field.Bool("require_signed_directory").Default(false),
		field.Time("expires_at").Nillable().Optional(),
		field.Time("last_fetch_at").Nillable().Optional(),
		field.Time("last_success_at").Nillable().Optional(),
		field.Text("last_error").Optional(),
		// Not null so the refresh claim is a plain comparison.
		field.Time("next_refresh_at").Default(UtcNow),
		field.JSON("warnings", []string{}).Optional(),
		field.Text("etag").Optional(),
	}
}

func (BotAuthDirectory) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("name").Unique(),
		index.Fields("url").Unique(),
		index.Fields("next_refresh_at"),
	}
}

func (BotAuthDirectory) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("keys", BotAuthKey.Type).
			Annotations(entsql.Annotation{
				OnDelete: entsql.Cascade,
			}),
	}
}
