//go:build ignore

// PP04 lab helper: creates the disposable Object Lock bucket on the loopback
// SeaweedFS lab (versioning + default COMPLIANCE retention of 1 day) using the
// lab ADMIN credential. Synthetic lab only; refuses non-loopback endpoints.
//
//	PP04_S3_ENDPOINT=http://127.0.0.1:7481 PP04_S3_BUCKET=charter-c04-protected-pp04bench \
//	PP04_S3_ADM_ACCESS=... PP04_S3_ADM_SECRET=... go run scripts/pp04/provision-bucket.go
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
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func main() {
	ep, bucket := os.Getenv("PP04_S3_ENDPOINT"), os.Getenv("PP04_S3_BUCKET")
	u, err := url.Parse(ep)
	if err != nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		fmt.Println("refusing: endpoint must be a literal loopback IP")
		os.Exit(2)
	}
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(os.Getenv("PP04_S3_ADM_ACCESS"), os.Getenv("PP04_S3_ADM_SECRET"), "")}
	c := s3.NewFromConfig(cfg, func(o *s3.Options) { o.BaseEndpoint = aws.String(ep); o.UsePathStyle = true })
	ctx := context.Background()
	if _, err = c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket), ObjectLockEnabledForBucket: aws.Bool(true)}); err != nil {
		fmt.Println("create bucket:", err)
	}
	_, err = c.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{Bucket: aws.String(bucket), ObjectLockConfiguration: &types.ObjectLockConfiguration{
		ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		Rule:              &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeCompliance, Days: aws.Int32(1)}}}})
	if err != nil {
		fmt.Println("object lock config:", err)
		os.Exit(1)
	}
	v, _ := c.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(bucket)})
	fmt.Println("bucket ready; versioning:", v.Status)
}
