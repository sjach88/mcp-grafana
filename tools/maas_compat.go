package tools

// MaaS gateway compatibility mode.
//
// RASP MaaS exposes Grafana through an API gateway
// (api.maasprovider.dreamlab.pl, fronted by Ring Publishing Accelerator)
// that enforces a (method, path, datasource-type) allowlist which breaks
// the default request shapes used by this server:
//
//   - GET  /api/datasources/uid/{uid}            -> 403 for loki datasources
//     (works for prometheus/cloudwatch/graphite; unknown uids are 403 too)
//   - GET  /api/datasources/uid/{uid}/resources/* and
//     /api/datasources/proxy/**                  -> 403 for loki
//   - POST on any .../resources/* path           -> 403
//     ("Method POST for path ... is forbidden"), only /api/ds/query may POST
//   - GET  /api/datasources/{id}                 -> 200 for every type
//   - GET  /api/datasources/{id}/resources/<short-path> -> 200 for every
//     type, but ONLY for the short resource paths (e.g. "labels",
//     "query_range") — the "loki/api/v1/..." prefixed variants are 403.
//
// Setting GRAFANA_MAAS_GATEWAY_COMPAT=1 therefore switches this server to
// request shapes that pass the allowlist:
//
//  1. datasource lookup by uid goes through GET /api/datasources (list)
//     followed by GET /api/datasources/{id};
//  2. the Loki client talks to /api/datasources/{id}/resources with the
//     "/loki/api/v1" prefix stripped from request paths;
//  3. the Prometheus client talks to /api/datasources/{id}/resources and
//     always converts POST to GET.
//
// Everything is behaviour-preserving when the env var is unset.

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/grafana/grafana-openapi-client-go/client/datasources"
	"github.com/grafana/grafana-openapi-client-go/models"
	mcpgrafana "github.com/grafana/mcp-grafana"
)

// maasGatewayCompat reports whether the MaaS gateway workarounds are enabled.
func maasGatewayCompat() bool {
	v := os.Getenv("GRAFANA_MAAS_GATEWAY_COMPAT")
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

// getDatasourceByUIDViaList resolves a datasource without ever touching the
// gateway-blocked /api/datasources/uid/{uid} route: list all datasources
// (allowed), find the uid, then fetch the full object by numeric id
// (allowed for every datasource type).
func getDatasourceByUIDViaList(ctx context.Context, uid string) (*models.DataSource, error) {
	c := mcpgrafana.GrafanaClientFromContext(ctx)
	list, err := c.Datasources.GetDataSources()
	if err != nil {
		return nil, fmt.Errorf("list datasources (maas compat): %w", err)
	}
	for _, item := range list.Payload {
		if item.UID != uid {
			continue
		}
		full, err := c.Datasources.GetDataSourceByIDWithParams(
			datasources.NewGetDataSourceByIDParamsWithContext(ctx).
				WithID(strconv.FormatInt(item.ID, 10)),
		)
		if err != nil {
			return nil, fmt.Errorf("get datasource by id %d (maas compat): %w", item.ID, err)
		}
		return full.Payload, nil
	}
	return nil, fmt.Errorf("datasource with UID '%s' not found. Please check if the datasource exists and is accessible", uid)
}

// maasDatasourceResourcesBase returns the id-based resources base path that
// the gateway allowlist accepts for every datasource type.
func maasDatasourceResourcesBase(ds *models.DataSource) string {
	return fmt.Sprintf("/api/datasources/%d/resources", ds.ID)
}

// maasStripLokiPrefix rewrites native Loki API paths to the short resource
// form: the gateway rejects ".../resources/loki/api/v1/labels" but accepts
// ".../resources/labels" (Grafana's Loki resource handler serves both).
func maasStripLokiPrefix(urlPath string) string {
	return strings.TrimPrefix(urlPath, "/loki/api/v1")
}
