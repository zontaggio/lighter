package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

type DockerImage struct {
	ID, Repository, Tag, Size, CreatedSince, CreatedAt, Reference string
	Containers                                                    []string
}

type ImageUsage struct{ Type, Size, Reclaimable string }

func DockerImages(ctx context.Context, a *app.App, h *store.Row) ([]DockerImage, ImageUsage, error) {
	var usage ImageUsage
	if !app.Functional(a.DB, h) || Transferred(h) {
		return nil, usage, errors.New("Validate this server first.")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	raw, err := remote.Run(ctx, a.Remote, h, "docker image ls --no-trunc --format '{{json .}}'")
	if err != nil {
		return nil, usage, err
	}
	containers, err := remote.Run(ctx, a.Remote, h, "docker ps -a --no-trunc --format '{{.ID}}' | xargs -r docker container inspect --format '{{.Image}}#{{.Name}}'")
	if err != nil {
		return nil, usage, err
	}
	used := map[string][]string{}
	for line := range strings.SplitSeq(containers, "\n") {
		if id, name, ok := strings.Cut(line, "#"); ok {
			used[id] = append(used[id], strings.TrimPrefix(name, "/"))
		}
	}
	var images []DockerImage
	for line := range strings.SplitSeq(raw, "\n") {
		var image DockerImage
		if json.Unmarshal([]byte(line), &image) != nil || image.ID == "" {
			continue
		}
		image.Reference = image.Repository + ":" + image.Tag
		if image.Repository == "<none>" || image.Tag == "<none>" {
			image.Reference = image.ID
		}
		image.Containers = used[image.ID]
		images = append(images, image)
	}
	for line := range strings.SplitSeq(remote.Try(ctx, a.Remote, h, "docker system df --format '{{json .}}'"), "\n") {
		var u ImageUsage
		if json.Unmarshal([]byte(line), &u) == nil && u.Type == "Images" {
			usage = u
			break
		}
	}
	return images, usage, nil
}

func DeleteDockerImage(ctx context.Context, a *app.App, h *store.Row, ref string) error {
	images, _, err := DockerImages(ctx, a, h)
	if err != nil {
		return err
	}
	for _, image := range images {
		if image.Reference != ref || ref == "" || strings.HasPrefix(ref, "-") {
			continue
		}
		if len(image.Containers) > 0 {
			return errors.New("This image is used by " + strings.Join(image.Containers, ", ") + ". Remove those containers first.")
		}
		_, err = remote.Run(ctx, a.Remote, h, "docker image rm -- "+remote.Quote(ref))
		return err
	}
	return errors.New("Unknown image, refresh the page and try again.")
}
