// SPDX-License-Identifier: Apache-2.0

// charter-migrate applies pending embedded migrations to a database. Used
// by the deployment tooling and the PP10 disposable drill (scripts/pp10_drill.sh)
// to provision fresh PostgreSQL instances with the same schema the
// application expects.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	database := flag.String("database", os.Getenv("CHARTER_TEST_DATABASE_URL"), "database URL (defaults to CHARTER_TEST_DATABASE_URL)")
	wait := flag.Duration("wait", 0, "wait up to this duration for the database to accept connections")
	flag.Parse()
	if *database == "" {
		fmt.Fprintln(os.Stderr, "charter-migrate: -database or CHARTER_TEST_DATABASE_URL is required")
		os.Exit(2)
	}
	cfg, err := pgxpool.ParseConfig(*database)
	if err != nil {
		fmt.Fprintf(os.Stderr, "charter-migrate: %v\n", err)
		os.Exit(1)
	}
	deadline := time.Now().Add(*wait)
	for {
		pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
		if err == nil {
			applied, err := migrate.Up(context.Background(), pool)
			pool.Close()
			if err != nil {
				fmt.Fprintf(os.Stderr, "charter-migrate: %v\n", err)
				os.Exit(1)
			}
			for _, name := range applied {
				fmt.Printf("applied %s\n", name)
			}
			return
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "charter-migrate: connect: %v\n", err)
			os.Exit(1)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
