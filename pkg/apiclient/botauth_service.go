package apiclient

import (
	"context"
	"fmt"
	"net/http"

	qs "github.com/google/go-querystring/query"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

type BotAuthService service

type BotAuthListOpts struct {
	UsableOnly bool `url:"usable_only,omitempty"`
}

// BotAuthList is the result of a conditional list. When NotModified is set, Directories is
// nil and the caller keeps what it has.
type BotAuthList struct {
	Directories models.BotAuthDirectories
	ETag        string
	NotModified bool
}

func (s *BotAuthService) List(ctx context.Context, opts BotAuthListOpts, etag string) (*BotAuthList, *Response, error) {
	params, err := qs.Values(opts)
	if err != nil {
		return nil, nil, fmt.Errorf("building query: %w", err)
	}

	u := s.client.URLPrefix + "/botauth?" + params.Encode()

	req, err := s.client.PrepareRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}

	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	var dirs models.BotAuthDirectories

	resp, err := s.client.Do(ctx, req, &dirs)
	if err != nil {
		return nil, resp, err
	}

	return &BotAuthList{
		Directories: dirs,
		ETag:        resp.Response.Header.Get("ETag"),
		NotModified: resp.Response.StatusCode == http.StatusNotModified,
	}, resp, nil
}
