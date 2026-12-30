package web

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/store"
)

func (s *Server) picturePages() {
	s.ProjectIcon = func(p *store.Row) ([]byte, error) {
		_, path, _ := picturePath(p)
		if path == "" || p.Str("icon_path") != path {
			return nil, errors.New("no icon")
		}
		return s.pictureFile("GET", path, p.Int("icon_s3_storage_id"), nil)
	}
	s.SaveProjectIcon = s.storePicture
	for _, path := range []string{"/profile/avatar", "/team/{team_id}/avatar", "/team/members/{user_id}/avatar", "/project/{project}/icon"} {
		s.page(path, s.picture)
	}
	for _, path := range []string{"/profile/avatar", "/team/avatar", "/project/{project}/icon"} {
		when := api.Ready
		if path == "/profile/avatar" {
			when = api.InSetup
		}
		for _, method := range []string{"POST", "DELETE"} {
			s.api.UI(method+" "+path, when, s.savePicture)
		}
	}
	for _, table := range []string{"users", "teams", "projects"} {
		s.DB.On(table, func(d *store.DB, e store.Event, r *store.Row) {
			if e == store.Purging {
				field, path, _ := picturePath(r)
				if path != "" && r.Str(field+"_path") == path {
					id := r.Int(field + "_s3_storage_id")
					if id == 0 && r.Str(field+"_storage_type") == "s3" {
						return
					}
					d.AfterCommit(func() { s.pictureFile("DELETE", path, id, nil) })
				}
			}
		})
	}
}

func picturePath(r *store.Row) (field, path, title string) {
	switch r.T.Name {
	case "teams":
		return "avatar", "team-avatars/" + r.Str("id") + "/avatar.jpg", "Team avatar"
	case "projects":
		if !scopePattern.MatchString("project:" + r.UUID()) {
			return "icon", "", "Project icon"
		}
		return "icon", "project-icons/" + r.UUID() + "/icon.jpg", "Project icon"
	}
	return "avatar", "avatars/" + r.Str("id") + "/avatar.jpg", "Profile picture"
}

func pictureURL(c *api.Ctx, r *store.Row) string {
	field, path, _ := picturePath(r)
	if path == "" || r.Str(field+"_path") != path {
		return ""
	}
	version := "?v=" + strconv.FormatInt(r.Time("updated_at").UnixMicro(), 10)
	if cdn := c.Settings().Str("image_cdn_url"); cdn != "" && r.Str(field+"_storage_type") == "s3" && c.DB.Exists("s3_storages", "id=? AND team_id=0 AND is_usable=1 AND type='s3'", r.Get(field+"_s3_storage_id")) {
		return strings.TrimRight(cdn, "/") + "/" + path + version
	}
	switch r.T.Name {
	case "teams":
		return "/team/" + r.Str("id") + "/avatar" + version
	case "projects":
		return "/project/" + r.UUID() + "/icon" + version
	}
	if r.ID() != c.Actor.User.ID() {
		return "/team/members/" + r.Str("id") + "/avatar" + version
	}
	return "/profile/avatar" + version
}

func pictureEditor(c *api.Ctx, r *store.Row, action string) Section {
	field, _, title := picturePath(r)
	section := Section{Title: title}
	if src := pictureURL(c, r); src != "" {
		section.Body = append(section.Body, Picture(src), Button{Label: "Remove", Action: "DELETE /ui" + action, Done: title + " removed."})
	}
	section.Body = append(section.Body, Form{Action: "POST /ui" + action, Submit: "Upload", Done: title + " updated.", Fields: []any{Field{Name: field, Type: "file", Label: title, Help: "JPEG, PNG or WebP, up to 5 MB and 6000 × 6000 pixels."}}})
	return section
}

type Picture string

func (s *Server) picture(c *api.Ctx) *Page {
	r := c.Actor.User
	if id := c.Param("user_id"); id != "" {
		r = c.DB.One("users", "id=? AND (id=? OR id IN (SELECT user_id FROM team_user WHERE team_id IN (SELECT team_id FROM team_user WHERE user_id=?)))", id, r.ID(), r.ID())
	} else if id := c.Param("team_id"); id != "" {
		r = c.DB.One("teams", "id=? AND id IN (SELECT team_id FROM team_user WHERE user_id=?)", id, r.ID())
	} else if id := c.Param("project"); id != "" {
		r = c.Project(id)
	}
	if r == nil {
		c.Fail(404, "Picture not found.")
	}
	field, path, _ := picturePath(r)
	if path == "" || r.Str(field+"_path") != path || r.Str(field+"_storage_type") == "s3" && r.Null(field+"_s3_storage_id") {
		c.Fail(404, "Picture not found.")
	}
	data, err := s.pictureFile("GET", path, r.Int(field+"_s3_storage_id"), nil)
	if err != nil || len(data) == 0 {
		c.Fail(404, "Picture not found.")
	}
	c.W.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	c.W.Header().Set("Content-Type", "image/jpeg")
	c.W.Write(data)
	return nil
}

func (s *Server) pictureFile(method, path string, id int64, data []byte) ([]byte, error) {
	if id != 0 {
		storage := s.DB.One("s3_storages", "id=? AND team_id=0 AND is_usable=1 AND type='s3'", id)
		if storage == nil {
			return nil, errors.New("The configured S3 storage is not available.")
		}
		return database.PictureS3(s.App, storage, method, path, data)
	}
	file := filepath.Join(s.DataDir, "images", path)
	switch method {
	case "GET":
		return os.ReadFile(file)
	case "DELETE":
		err := os.Remove(file)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return nil, err
	}
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".picture-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return nil, os.Rename(f.Name(), file)
}

func (s *Server) savePicture(c *api.Ctx) (int, any) {
	r := c.Actor.User
	if id := c.Param("project"); id != "" {
		r = c.Project(id)
		c.Authorize("update", r)
	} else if strings.HasSuffix(c.R.URL.Path, "/team/avatar") {
		r = c.DB.Find("teams", c.Team)
		c.Authorize("update", r)
	}
	field, path, title := picturePath(r)
	if path == "" {
		c.Fail(400, "Unable to store the project icon: the project UUID is not valid.")
	}
	if c.R.Method == "DELETE" {
		if r.Str(field+"_path") == path {
			if err := s.removePicture(r, field, path); err != nil {
				c.Fail(400, "Unable to remove the "+strings.ToLower(title)+".")
			}
		}
		c.DB.Update(r, body{field + "_path": nil, field + "_storage_type": nil, field + "_s3_storage_id": nil, "updated_at": store.Now()})
	} else if err := s.storePicture(r, uploadedJPEG(c, field)); err != nil {
		c.Fail(400, "Unable to store the "+strings.ToLower(title)+".")
	}
	return 200, body{}
}

func (s *Server) removePicture(r *store.Row, field, path string) error {
	id := r.Int(field + "_s3_storage_id")
	if id == 0 && r.Str(field+"_storage_type") == "s3" {
		return nil // The storage is gone.
	}
	_, err := s.pictureFile("DELETE", path, id, nil)
	return err
}

func (s *Server) storePicture(r *store.Row, data []byte) error {
	field, path, _ := picturePath(r)
	if path == "" {
		return errors.New("invalid UUID")
	}
	changes := body{field + "_path": path, field + "_storage_type": "local", field + "_s3_storage_id": nil, "updated_at": store.Now()}
	id := int64(0)
	if s.Settings().Str("avatar_storage_type") == "s3" {
		if id = s.Settings().Int("avatar_s3_storage_id"); id != 0 {
			changes[field+"_storage_type"], changes[field+"_s3_storage_id"] = "s3", id
		}
	}
	if _, err := s.pictureFile("PUT", path, id, data); err != nil {
		return err
	}
	if r.Str(field+"_path") == path && r.Int(field+"_s3_storage_id") != id {
		s.removePicture(r, field, path)
	}
	s.DB.Update(r, changes)
	return nil
}

func uploadedJPEG(c *api.Ctx, field string) []byte {
	const limit = 5120 << 10
	c.R.Body = http.MaxBytesReader(c.W, c.R.Body, limit+65536)
	f, _, err := c.R.FormFile(field)
	if err != nil {
		panic(app.Invalid(field, "The "+field+" field must be an image."))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		panic(app.Invalid(field, "The "+field+" field must not be greater than 5120 kilobytes."))
	}
	config, kind, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || kind != "png" && kind != "jpeg" {
		panic(app.Invalid(field, "The "+field+" field must be a file of type: jpg, jpeg, png, webp."))
	}
	w, h := config.Width, config.Height
	if w > 6000 || h > 6000 || w < 1 || h < 1 {
		panic(app.Invalid(field, "The "+field+" field has invalid image dimensions."))
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		panic(app.Invalid(field, "Unable to read the uploaded profile picture."))
	}
	if kind == "jpeg" && w <= 256 && h <= 256 {
		return data
	}
	size := min(w, h)
	out := image.NewRGBA(image.Rect(0, 0, 256, 256))
	for y := range 256 {
		for x := range 256 {
			var red, green, blue, n uint64
			for sy := y * size / 256; sy < max(y*size/256+1, (y+1)*size/256); sy++ {
				for sx := x * size / 256; sx < max(x*size/256+1, (x+1)*size/256); sx++ {
					r, g, b, a := img.At((w-size)/2+sx, (h-size)/2+sy).RGBA()
					red += uint64(r + 65535 - a)
					green += uint64(g + 65535 - a)
					blue += uint64(b + 65535 - a)
					n++
				}
			}
			out.SetRGBA(x, y, color.RGBA{uint8(red / n >> 8), uint8(green / n >> 8), uint8(blue / n >> 8), 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, out, &jpeg.Options{Quality: 80}); err != nil {
		c.Fail(400, "Unable to compress the profile picture.")
	}
	return buf.Bytes()
}
