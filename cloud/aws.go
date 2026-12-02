package cloud

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// AWS returns STS identity, IAM privilege-escalation candidates, S3 ACL
// findings and EC2 security-group open ports.
func (e *Enumerator) AWS(ctx context.Context) ([]Asset, error) {
	region := strings.TrimSpace(e.Config.AWSRegion)
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_REGION"))
	}
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
	}
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(region),
	}
	if e.Client != nil {
		opts = append(opts, awsconfig.WithHTTPClient(e.Client))
	}
	if key, secret, ok := e.credential("aws"); ok && key != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(key, secret, "")))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("cloud: aws config: %w", err)
	}
	var out []Asset

	if id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err == nil {
		out = append(out, Asset{
			Provider: "aws", Type: "identity", Name: deref(id.Arn), ID: deref(id.Account),
			Detail: "AWS caller identity " + deref(id.UserId), Severity: "info",
		})
	}
	out = append(out, e.awsIAM(ctx, cfg)...)
	out = append(out, e.awsS3(ctx, cfg)...)
	out = append(out, e.awsEC2(ctx, cfg)...)
	return out, nil
}

// awsIAM flags users with AdministratorAccess, the shortest privilege-escalation
// path on an AWS account.
func (e *Enumerator) awsIAM(ctx context.Context, cfg aws.Config) []Asset {
	client := iam.NewFromConfig(cfg)
	users, err := client.ListUsers(ctx, &iam.ListUsersInput{})
	if err != nil {
		return nil
	}
	var out []Asset
	for _, u := range users.Users {
		name := deref(u.UserName)
		pol, err := client.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: u.UserName})
		if err != nil {
			continue
		}
		for _, p := range pol.AttachedPolicies {
			if strings.Contains(strings.ToLower(deref(p.PolicyName)), "administrator") {
				out = append(out, Asset{
					Provider: "aws", Type: "iam", Name: name, ID: deref(u.UserId),
					Detail: "user has " + deref(p.PolicyName) + " (privilege escalation path)", Severity: "high",
				})
			}
		}
	}
	return out
}

// awsS3 flags buckets whose ACL grants AllUsers or AuthenticatedUsers.
func (e *Enumerator) awsS3(ctx context.Context, cfg aws.Config) []Asset {
	client := s3.NewFromConfig(cfg)
	buckets, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil
	}
	var out []Asset
	for _, b := range buckets.Buckets {
		name := deref(b.Name)
		out = append(out, Asset{Provider: "aws", Type: "s3", Name: name, Detail: "S3 bucket", Severity: "info"})
		acl, err := client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: b.Name})
		if err != nil {
			continue
		}
		for _, g := range acl.Grants {
			uri := ""
			if g.Grantee != nil {
				uri = deref(g.Grantee.URI)
			}
			if strings.Contains(uri, "AllUsers") || strings.Contains(uri, "AuthenticatedUsers") {
				out = append(out, Asset{
					Provider: "aws", Type: "s3-acl", Name: name,
					Detail: "bucket ACL grants " + uri, Severity: "high",
				})
			}
		}
	}
	return out
}

// awsEC2 flags security groups open to 0.0.0.0/0 on non-web ports.
func (e *Enumerator) awsEC2(ctx context.Context, cfg aws.Config) []Asset {
	client := ec2.NewFromConfig(cfg)
	groups, err := client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{})
	if err != nil {
		return nil
	}
	var out []Asset
	for _, g := range groups.SecurityGroups {
		for _, p := range g.IpPermissions {
			if !openToWorld(p) {
				continue
			}
			from, to := int32(0), int32(0)
			if p.FromPort != nil {
				from = *p.FromPort
			}
			if p.ToPort != nil {
				to = *p.ToPort
			}
			out = append(out, Asset{
				Provider: "aws", Type: "security-group", Name: deref(g.GroupId),
				Region:   cfg.Region,
				Detail:   fmt.Sprintf("group %s open to 0.0.0.0/0 on %d-%d (%s)", deref(g.GroupName), from, to, deref(p.IpProtocol)),
				Severity: "medium",
			})
		}
	}
	return out
}

func openToWorld(p ec2types.IpPermission) bool {
	for _, r := range p.IpRanges {
		if deref(r.CidrIp) == "0.0.0.0/0" {
			return true
		}
	}
	for _, r := range p.Ipv6Ranges {
		if deref(r.CidrIpv6) == "::/0" {
			return true
		}
	}
	return false
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
