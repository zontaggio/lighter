package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"jangada/internal/access"
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/store"
)

func deleteServices(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: jangada services:delete")
	}
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	api.New(a)
	return selectDeletion(a, os.Stdin, os.Stdout)
}

func selectDeletion(a *app.App, in io.Reader, out io.Writer) error {
	reader := bufio.NewScanner(in)
	ask := func(prompt string) string {
		fmt.Fprintln(out, prompt)
		if !reader.Scan() {
			return ""
		}
		return strings.TrimSpace(reader.Text())
	}
	kind := strings.ToLower(ask("Delete which kind of resource? Application, Database, Service or Server"))
	tables := map[string][]string{"application": {"applications"}, "database": access.DatabaseTables, "service": {"services"}, "server": {"servers"}}[kind]
	if tables == nil {
		return errors.New("unknown resource type")
	}
	var choices []*store.Row
	for _, table := range tables {
		for _, r := range a.DB.All(table, "id > 0 ORDER BY id") {
			choices = append(choices, r)
			fmt.Fprintf(out, "%d. %s (%s, %s)\n", len(choices), r.Str("name"), table, r.UUID())
		}
	}
	if len(choices) == 0 {
		fmt.Fprintln(out, "No resources to delete.")
		return nil
	}
	var selected []*store.Row
	for _, choice := range strings.Split(ask("Enter the numbers to delete, separated by commas."), ",") {
		i, err := strconv.Atoi(strings.TrimSpace(choice))
		if err != nil || i < 1 || i > len(choices) {
			return errors.New("invalid selection")
		}
		if !slices.Contains(selected, choices[i-1]) {
			selected = append(selected, choices[i-1])
		}
	}
	for _, r := range selected {
		if !strings.EqualFold(ask("Delete "+r.Str("name")+" ("+r.UUID()+")? Type yes to confirm."), "yes") {
			break
		}
		if r.T.Name == "servers" {
			a.DB.Delete(r)
			a.Jobs.Push("delete_server", map[string]any{"server": r.ID()})
		} else {
			a.Jobs.Push("delete_resource", map[string]any{"table": r.T.Name, "id": r.ID()})
		}
	}
	return reader.Err()
}
