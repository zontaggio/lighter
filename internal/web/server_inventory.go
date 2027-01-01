package web

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/server"
)

// Sort and filter before taking the requested page. Links keep the query,
// while changing any filter starts from the first page.
func inventory(q url.Values, table Table, columns []string, values [][]string) []any {
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	sort := q.Get("sort")
	options := []Option{{Label: "Default"}}
	index := -1
	for i, key := range columns {
		for _, dir := range []string{"asc", "desc"} {
			value := key + "_" + dir
			options = append(options, Option{Value: value, Label: table.Head[i] + " " + dir})
			if value == sort {
				index = i
			}
		}
	}
	var rows []int
	for i, v := range values {
		if strings.Contains(strings.ToLower(table.Rows[i].Find+" "+v[0]), search) {
			rows = append(rows, i)
		}
	}
	if index >= 0 {
		slices.SortStableFunc(rows, func(i, j int) int {
			a, b := values[i], values[j]
			diff := natural(a[index], b[index])
			if diff == 0 {
				return natural(a[0], b[0])
			}
			if strings.HasSuffix(sort, "_desc") {
				return -diff
			}
			return diff
		})
	}
	size, err := strconv.Atoi(q.Get("per_page"))
	if err != nil {
		size = 10
	}
	size = max(1, min(100, size))
	last := max(1, (len(rows)+size-1)/size)
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(1, min(page, last))
	all := table.Rows
	table.Rows = nil
	for _, i := range rows[(page-1)*size : min(page*size, len(rows))] {
		table.Rows = append(table.Rows, all[i])
	}
	query := Query{Fields: []any{Field{Name: "search", Label: "Search", Value: q.Get("search")}, Field{Name: "sort", Label: "Sort by", Type: "select", Value: sort, Options: options}, Field{Name: "per_page", Label: "Rows per page", Type: "number", Value: size}}}
	if q.Get("tab") != "" {
		query.Fields = append(query.Fields, Field{Name: "tab", Type: "hidden", Value: q.Get("tab")})
	}
	out := []any{query, table}
	if last > 1 {
		for _, link := range []struct {
			label string
			n     int
		}{{"Previous", page - 1}, {"Next", page + 1}} {
			if link.n > 0 && link.n <= last {
				q.Set("page", strconv.Itoa(link.n))
				out = append(out, Button{Label: link.label, URL: "?" + q.Encode()})
			}
		}
		out = append(out, Text(fmt.Sprintf("Page %d of %d", page, last)))
	}
	return out
}

func imageSize(size string) string {
	number := strings.TrimRight(size, " kKMGTPEB")
	n, _ := strconv.ParseFloat(number, 64)
	unit := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(size, number)))
	for _, prefix := range []string{"B", "KB", "MB", "GB", "TB", "PB"} {
		if unit == prefix {
			return fmt.Sprintf("%020.0f", n)
		}
		n *= 1000
	}
	return ""
}

func hostImages(x *place) []any {
	images, usage, err := server.DockerImages(x.R.Context(), x.App, x.Row)
	if err != nil {
		return []any{Alert{Kind: "warn", Text: "Could not list Docker images."}}
	}
	t := Table{Head: []string{"Repository", "Tag", "Image ID", "Created", "Size", "Containers", ""}, Empty: "No images found."}
	var values [][]string
	for _, image := range images {
		id := strings.TrimPrefix(image.ID, "sha256:")
		id = id[:min(12, len(id))]
		used := strings.Join(image.Containers, ", ")
		var action any
		if used == "" {
			action = Button{Label: "Delete", Kind: "danger", Action: "DELETE /ui" + x.URL + "/images", Body: body{"reference": image.Reference}, Confirm: &Confirm{Title: "Delete unused image?", Text: image.Reference}}
		}
		t.Rows = append(t.Rows, Row{Cells: []any{image.Repository, image.Tag, id, image.CreatedSince, image.Size, used, action}, Find: image.ID + " " + used})
		values = append(values, []string{image.Reference, image.Tag, id, image.CreatedAt, imageSize(image.Size), used})
	}
	out := inventory(x.R.URL.Query(), t, strings.Fields("repository tag id created size used"), values)
	if usage.Size != "" {
		out = append([]any{Facts{{"Image size", usage.Size}, {"Reclaimable", usage.Reclaimable}}}, out...)
	}
	return out
}

func (s *Server) deleteHostImage(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	c.Check([]string{"reference"}, nil)
	ref := c.Str("reference")
	if err := server.DeleteDockerImage(c.R.Context(), c.App, h, ref); err != nil {
		c.Fail(422, err.Error())
	}
	c.Audit("ui.server.docker_image_deleted", body{"team_id": c.Team, "server_uuid": h.UUID(), "server_name": h.Str("name"), "image": ref})
	return 200, body{}
}
