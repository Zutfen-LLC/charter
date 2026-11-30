//go:build ignore

// PP04 lab helper: reports how many ListObjectVersions pages (and how many
// entries per page) the loopback lab storage returns for a prefix, with the
// default page size, using the lab ADMIN credential. Synthetic lab only.
//
//	PP04_S3_ENDPOINT=http://127.0.0.1:7481 PP04_S3_BUCKET=... PP04_S3_ADM_ACCESS=... \
//	PP04_S3_ADM_SECRET=... go run scripts/pp04/list-pages.go charter/v1/<deployment>/<tenant>/
package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func main() {
	ep := os.Getenv("PP04_S3_ENDPOINT")
	u, err := url.Parse(ep)
	if err != nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || len(os.Args) < 2 {
		fmt.Println("usage: refusing non-loopback endpoint or missing prefix")
		os.Exit(2)
	}
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(os.Getenv("PP04_S3_ADM_ACCESS"), os.Getenv("PP04_S3_ADM_SECRET"), "")}
	c := s3.NewFromConfig(cfg, func(o *s3.Options) { o.BaseEndpoint = aws.String(ep); o.UsePathStyle = true })
	p := s3.NewListObjectVersionsPaginator(c, &s3.ListObjectVersionsInput{Bucket: aws.String(os.Getenv("PP04_S3_BUCKET")), Prefix: aws.String(os.Args[1])})
	pages, total, first := 0, 0, -1
	for p.HasMorePages() && pages < 50 {
		pg, err := p.NextPage(context.Background())
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		n := len(pg.Versions) + len(pg.DeleteMarkers)
		if first < 0 {
			first = n
		}
		pages++
		total += n
	}
	fmt.Printf("pages=%d (capped at 50) entries=%d first_page_entries=%d\n", pages, total, first)
}
