package config

import (
	"strings"
	"testing"
)

func TestDatabaseDockerScope(t *testing.T) {
	valid := Database{Name: "mail-db", Engine: "postgresql", DSNEnv: "TEST_DSN", AuthDockerSocket: "/run/docker.sock", AuthDockerContainer: "mp-postgres"}
	if err := validateDatabases([]Database{valid}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Database){
		func(d *Database) { d.Engine = "mysql" },
		func(d *Database) { d.AuthDockerSocket = "" },
		func(d *Database) { d.AuthDockerSocket = "/" },
		func(d *Database) { d.AuthDockerSocket = "relative.sock" },
		func(d *Database) { d.AuthDockerContainer = "../postgres" },
		func(d *Database) { d.AuthDockerContainer = "" },
		func(d *Database) { d.AuthLog = "/var/log/pg.log" },
		func(d *Database) { d.Name = strings.Repeat("a", 63) },
	} {
		d := valid
		change(&d)
		if validateDatabases([]Database{d}) == nil {
			t.Fatalf("accepted invalid scope: %+v", d)
		}
	}
	second := valid
	second.Name = "duplicate"
	if validateDatabases([]Database{valid, second}) == nil {
		t.Fatal("same cluster counted twice")
	}
}
