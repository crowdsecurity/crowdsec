package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-openapi/strfmt"

	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func optDateTime(t *time.Time) *strfmt.DateTime {
	if t == nil {
		return nil
	}

	return new(strfmt.DateTime(*t))
}

// The usable view leaves out what changes on every fetch, so its ETag only moves when the keys do.
func botAuthDirectoryModel(d *ent.BotAuthDirectory, usable bool) *models.BotAuthDirectory {
	labels := d.Labels
	if labels == nil {
		labels = []string{}
	}

	m := &models.BotAuthDirectory{
		Name:                   new(d.Name),
		URL:                    new(d.URL),
		Labels:                 labels,
		Description:            d.Description,
		Origin:                 d.Origin,
		RequireSignedDirectory: new(d.RequireSignedDirectory),
		ExpiresAt:              optDateTime(d.ExpiresAt),
		Keys:                   make([]*models.BotAuthKey, 0, len(d.Edges.Keys)),
	}

	if !usable {
		m.CreatedAt = optDateTime(&d.CreatedAt)
		m.UpdatedAt = optDateTime(&d.UpdatedAt)
		m.LastFetchAt = optDateTime(d.LastFetchAt)
		m.LastSuccessAt = optDateTime(d.LastSuccessAt)
		m.LastError = d.LastError
		m.NextRefreshAt = optDateTime(&d.NextRefreshAt)
		m.Warnings = d.Warnings
	}

	for _, k := range d.Edges.Keys {
		m.Keys = append(m.Keys, &models.BotAuthKey{
			Thumbprint:      new(k.Thumbprint),
			Nbf:             k.Nbf,
			Exp:             k.Exp,
			Jwk:             json.RawMessage(k.Jwk),
			DirectorySigned: new(k.DirectorySigned),
			Supported:       new(k.Supported),
		})
	}

	return m
}

// The WAF polls every minute, so most polls end in a 304.
func writeWithETag(gctx *gin.Context, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		gctx.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
		return
	}

	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`

	gctx.Header("ETag", etag)

	if gctx.GetHeader("If-None-Match") == etag {
		gctx.Status(http.StatusNotModified)
		return
	}

	gctx.Data(http.StatusOK, "application/json; charset=utf-8", body)
}

func (c *Controller) GetBotAuthDirectories(gctx *gin.Context) {
	usable := gctx.Query("usable_only") == "true"

	dirs, err := c.DBClient.ListBotAuthDirectories(gctx.Request.Context())
	if err != nil {
		c.HandleDBErrors(gctx, err)
		return
	}

	if usable {
		dirs = database.UsableBotAuthDirectories(dirs, time.Now())
	}

	resp := make(models.BotAuthDirectories, 0, len(dirs))
	for _, d := range dirs {
		resp = append(resp, botAuthDirectoryModel(d, usable))
	}

	writeWithETag(gctx, resp)
}
