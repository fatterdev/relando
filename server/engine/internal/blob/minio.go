package blob

import (
	"context"
	"os"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Store struct {
	Client          *minio.Client
	PresignClient   *minio.Client
	Bucket          string
	PresignRedirect bool
}

func parseEndpoint(raw string, defaultSSL bool) (string, bool) {
	host := raw
	useSSL := defaultSSL
	switch {
	case strings.HasPrefix(raw, "http://"):
		host = strings.TrimPrefix(raw, "http://")
		useSSL = false
	case strings.HasPrefix(raw, "https://"):
		host = strings.TrimPrefix(raw, "https://")
		useSSL = true
	}
	return host, useSSL
}

func Connect(ctx context.Context) (*Store, error) {
	endpoint := env("S3_ENDPOINT", "localhost:9000")
	access := env("S3_ACCESS_KEY", "relando")
	secret := env("S3_SECRET_KEY", "relando-secret")
	bucket := env("S3_BUCKET", "relando-artifacts")
	defaultSSL := os.Getenv("S3_USE_SSL") == "true"

	host, useSSL := parseEndpoint(endpoint, defaultSSL)
	cli, err := minio.New(host, &minio.Options{
		Creds:  credentials.NewStaticV4(access, secret, ""),
		Secure: useSSL,
	})
	if err != nil {
		return nil, err
	}
	exists, err := cli.BucketExists(ctx, bucket)
	if err != nil {
		return nil, err
	}
	if !exists {
		if err := cli.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
			return nil, err
		}
	}

	presignCli := cli
	if pub := os.Getenv("ENGINE_S3_PUBLIC_ENDPOINT"); pub != "" {
		pubHost, pubSSL := parseEndpoint(pub, defaultSSL)
		if pcli, err := minio.New(pubHost, &minio.Options{
			Creds:        credentials.NewStaticV4(access, secret, ""),
			Secure:       pubSSL,
			BucketLookup: minio.BucketLookupPath,
		}); err == nil {
			presignCli = pcli
		}
	}

	return &Store{
		Client:          cli,
		PresignClient:   presignCli,
		Bucket:          bucket,
		PresignRedirect: os.Getenv("ENGINE_ARTIFACT_PRESIGN_REDIRECT") == "true",
	}, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
