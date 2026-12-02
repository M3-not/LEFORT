package meta

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// ValidateAWSCredentials calls sts:GetCallerIdentity with the retrieved temporary
// credentials and returns the account/ARN it resolves to. It records the result
// only: the credentials are never used for any other action.
func ValidateAWSCredentials(ctx context.Context, accessKey, secretKey, sessionToken, region string) (string, error) {
	if accessKey == "" || secretKey == "" {
		return "", fmt.Errorf("cloudmeta: missing AWS credentials")
	}
	if region == "" {
		region = "us-east-1"
	}
	cfg := aws.Config{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(accessKey, secretKey, sessionToken),
	}
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("cloudmeta: sts:GetCallerIdentity: %w", err)
	}
	return fmt.Sprintf("account=%s arn=%s userid=%s", aws.ToString(out.Account), aws.ToString(out.Arn), aws.ToString(out.UserId)), nil
}
