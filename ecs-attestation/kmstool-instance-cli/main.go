// Copyright (c) 2026 Alibaba Group and its affiliates

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/aliyun/alibabacloud-attestation/sdk/attest/vtpm"
	"github.com/aliyun/alibabacloud-attestation/sdk/kms"
)

// version and buildType are overridden at build time with
// -ldflags "-X main.version=... -X main.buildType=..."; builds without
// injection report "dev". The VCS revision and dirty state come from Go's
// build info.
var (
	version   = "dev"
	buildType = "dev"
)

// formatVersion reports the version, build type, and the VCS revision the
// binary was built from, marking dirty working trees.
func formatVersion() string {
	v := version
	if buildType != "dev" {
		v += "-" + buildType
	}
	commit, dirty := vcsInfo()
	if commit == "" {
		return v
	}
	if dirty {
		return fmt.Sprintf("%s (commit %s, dirty)", v, commit)
	}
	return fmt.Sprintf("%s (commit %s)", v, commit)
}

// vcsInfo returns the short commit hash and dirty flag embedded by go build.
func vcsInfo() (commit string, dirty bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) > 7 {
				commit = s.Value[:7]
			} else {
				commit = s.Value
			}
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	return commit, dirty
}

// Environment variables accepted as fallbacks for sensitive parameters,
// so secrets need not appear in process lists or shell history.
// Credential names follow the Alibaba Cloud SDK convention.
const (
	envAccessKeyID     = "ALIBABA_CLOUD_ACCESS_KEY_ID"
	envAccessKeySecret = "ALIBABA_CLOUD_ACCESS_KEY_SECRET"
	envSecurityToken   = "ALIBABA_CLOUD_SECURITY_TOKEN"
	envPlaintext       = "KMSTOOL_PLAINTEXT"
	envCiphertext      = "KMSTOOL_CIPHERTEXT"
)

// Global configuration
var (
	endpoint        string
	accessKeyID     string
	accessKeySecret string
	securityToken   string
	caCert          string
	httpTimeout     string
)

func main() {
	// Parse subcommand
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "encrypt":
		runEncrypt(os.Args[2:])
	case "decrypt":
		runDecrypt(os.Args[2:])
	case "genkey", "generate-data-key":
		runGenerateDataKey(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("kmstool-instance-cli version %s\n", formatVersion())
		os.Exit(0)
	case "help", "--help", "-h":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Error: Unknown command '%s'\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `kmstool-instance-cli - KMS tool for Alibaba Cloud ECS Attestation

USAGE:
    kmstool-instance-cli <command> [options]

COMMANDS:
    encrypt                Encrypt plaintext using KMS
    decrypt                Decrypt ciphertext using KMS
    genkey                 Generate a data key
    generate-data-key      Alias for genkey
    version                Print version information
    help                   Print this help message

EXAMPLES:
    # Encrypt plaintext
    kmstool-instance-cli encrypt \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --key-id <key-id> \
        --plaintext <base64-plaintext>

    # Decrypt ciphertext
    kmstool-instance-cli decrypt \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --ciphertext <base64-ciphertext>

    # Generate data key
    kmstool-instance-cli genkey \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --key-id <key-id> \
        --key-spec AES_256

For more information on a specific command, run:
    kmstool-instance-cli <command> --help

ENVIRONMENT:
    Sensitive parameters fall back to environment variables when the
    corresponding flag is omitted (an explicit flag always takes precedence):
    ALIBABA_CLOUD_ACCESS_KEY_ID       fallback for --access-key-id
    ALIBABA_CLOUD_ACCESS_KEY_SECRET   fallback for --access-key-secret
    ALIBABA_CLOUD_SECURITY_TOKEN      fallback for --security-token
    KMSTOOL_PLAINTEXT                 fallback for --plaintext (encrypt)
    KMSTOOL_CIPHERTEXT                fallback for --ciphertext (decrypt)
`)
}

func runEncrypt(args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	keyID := fs.String("key-id", "", "KMS master key ID (required)")
	plaintext := fs.String("plaintext", "", "Base64-encoded plaintext (required)")
	encCtx := fs.String("encryption-context", "", "Encryption context as JSON (e.g., '{\"key\":\"value\"}')")

	parseCommonFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `USAGE:
    kmstool-instance-cli encrypt [options]

OPTIONS:
    --key-id <key-id>             KMS master key ID (required)
    --plaintext <base64>          Base64-encoded plaintext (required; or env KMSTOOL_PLAINTEXT)
    --encryption-context <json>   Encryption context as JSON (optional)
    --endpoint <endpoint>         KMS service endpoint
    --access-key-id <id>          Access Key ID (or env ALIBABA_CLOUD_ACCESS_KEY_ID)
    --access-key-secret <secret>  Access Key Secret (or env ALIBABA_CLOUD_ACCESS_KEY_SECRET)
    --security-token <token>      Security Token (optional; or env ALIBABA_CLOUD_SECURITY_TOKEN)
    --ca-cert <path>              CA certificate file path (PEM format, optional, for dedicated endpoint)
    --http-timeout <duration>     HTTP request timeout (e.g., 30s, 1m) (optional)
    --help                        Print this help message

OUTPUT:
    {"ciphertext":"<base64-encoded-ciphertext>"}
`)
	}

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}
	resolveCommonEnv()

	// Validate required parameters
	if *keyID == "" {
		fmt.Fprintf(os.Stderr, "Error: --key-id is required\n")
		fs.Usage()
		os.Exit(1)
	}

	*plaintext = valueOrEnv(*plaintext, envPlaintext)
	if *plaintext == "" {
		fmt.Fprintf(os.Stderr, "Error: --plaintext is required (or env KMSTOOL_PLAINTEXT)\n")
		fs.Usage()
		os.Exit(1)
	}

	// Parse encryption context
	ec, err := parseEncryptionContext(*encCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Validate configuration
	if err := validateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create KMS client
	client, err := createKMSClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to create KMS client: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	// Build request
	req := &kms.EncryptRequest{
		KeyId:             *keyID,
		Plaintext:         *plaintext, // Already Base64 string
		EncryptionContext: ec,
	}

	// Call Encrypt
	resp, err := client.Encrypt(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Encrypt failed: %v\n", err)
		os.Exit(1)
	}

	// Output ciphertext as JSON (already Base64 string from KMS)
	printJSON(map[string]string{"ciphertext": resp.CiphertextBlob})

	os.Exit(0)
}

func runDecrypt(args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	ciphertext := fs.String("ciphertext", "", "Base64-encoded ciphertext (required)")
	encCtx := fs.String("encryption-context", "", "Encryption context as JSON (e.g., '{\"key\":\"value\"}')")
	noRecipient := fs.Bool("no-recipient", false, "Disable attestation-based Recipient mechanism (for testing without attestation)")

	parseCommonFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `USAGE:
    kmstool-instance-cli decrypt [options]

OPTIONS:
    --ciphertext <base64>         Base64-encoded ciphertext (required; or env KMSTOOL_CIPHERTEXT)
    --encryption-context <json>   Encryption context as JSON (optional)
    --no-recipient                Disable Recipient/attestation (for testing without attestation)
    --endpoint <endpoint>         KMS service endpoint
    --access-key-id <id>          Access Key ID (or env ALIBABA_CLOUD_ACCESS_KEY_ID)
    --access-key-secret <secret>  Access Key Secret (or env ALIBABA_CLOUD_ACCESS_KEY_SECRET)
    --security-token <token>      Security Token (optional; or env ALIBABA_CLOUD_SECURITY_TOKEN)
    --ca-cert <path>              CA certificate file path (PEM format, optional, for dedicated endpoint)
    --http-timeout <duration>     HTTP request timeout (e.g., 30s, 1m) (optional)
    --help                        Print this help message

OUTPUT:
    {"plaintext":"<base64-encoded-plaintext>"}
`)
	}

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}
	resolveCommonEnv()

	// Validate required parameters
	*ciphertext = valueOrEnv(*ciphertext, envCiphertext)
	if *ciphertext == "" {
		fmt.Fprintf(os.Stderr, "Error: --ciphertext is required (or env KMSTOOL_CIPHERTEXT)\n")
		fs.Usage()
		os.Exit(1)
	}

	// Parse encryption context
	ec, err := parseEncryptionContext(*encCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Validate configuration
	if err := validateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create KMS client
	client, err := createKMSClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to create KMS client: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	// Build request (ciphertext is already Base64 string).
	// Recipient/attestation binding is enabled by default — this CLI is designed for
	// ECS instances with vTPM attestation enabled, where the binding is what makes
	// the returned plaintext safe to consume. Use --no-recipient to disable for
	// testing without attestation.
	req := &kms.DecryptRequest{
		CiphertextBlob:    *ciphertext,
		EncryptionContext: ec,
		UseRecipient:      !*noRecipient,
	}

	// Call Decrypt
	resp, err := client.Decrypt(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Decrypt failed: %v\n", err)
		os.Exit(1)
	}

	// Output plaintext as JSON (already Base64 string from KMS)
	printJSON(map[string]string{"plaintext": resp.Plaintext})

	os.Exit(0)
}

func runGenerateDataKey(args []string) {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	keyID := fs.String("key-id", "", "KMS master key ID (required)")
	keySpec := fs.String("key-spec", string(kms.KEY_SPEC_AES_256), "Data key spec: AES_256 or AES_128 (optional, default AES_256)")
	encCtx := fs.String("encryption-context", "", "Encryption context as JSON (e.g., '{\"key\":\"value\"}')")
	noRecipient := fs.Bool("no-recipient", false, "Disable attestation-based Recipient mechanism (for testing without attestation)")

	parseCommonFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `USAGE:
    kmstool-instance-cli genkey [options]

OPTIONS:
    --key-id <key-id>             KMS master key ID (required)
    --key-spec <spec>             Data key spec: AES_256 or AES_128 (optional, default AES_256)
    --encryption-context <json>   Encryption context as JSON (optional)
    --no-recipient                Disable Recipient/attestation (for testing without attestation)
    --endpoint <endpoint>         KMS service endpoint
    --access-key-id <id>          Access Key ID (or env ALIBABA_CLOUD_ACCESS_KEY_ID)
    --access-key-secret <secret>  Access Key Secret (or env ALIBABA_CLOUD_ACCESS_KEY_SECRET)
    --security-token <token>      Security Token (optional; or env ALIBABA_CLOUD_SECURITY_TOKEN)
    --ca-cert <path>              CA certificate file path (PEM format, optional, for dedicated endpoint)
    --http-timeout <duration>     HTTP request timeout (e.g., 30s, 1m) (optional)
    --help                        Print this help message

OUTPUT:
    {"ciphertext":"<base64-encoded-encrypted-key>","plaintext":"<base64-encoded-plaintext-key>"}
`)
	}

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}
	resolveCommonEnv()

	// Validate required parameters
	if *keyID == "" {
		fmt.Fprintf(os.Stderr, "Error: --key-id is required\n")
		fs.Usage()
		os.Exit(1)
	}

	// Validate key spec if provided
	var spec *kms.KeySpec
	if *keySpec != "" {
		s := kms.KeySpec(*keySpec)
		if s != kms.KEY_SPEC_AES_256 && s != kms.KEY_SPEC_AES_128 {
			fmt.Fprintf(os.Stderr, "Error: Invalid key-spec '%s'. Must be AES_256 or AES_128\n", *keySpec)
			os.Exit(1)
		}
		spec = &s
	}

	// Parse encryption context
	ec, err := parseEncryptionContext(*encCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Validate configuration
	if err := validateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create KMS client
	client, err := createKMSClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to create KMS client: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	// Build request. Recipient/attestation binding is enabled by default
	// (see runDecrypt for rationale). Use --no-recipient to disable.
	req := &kms.GenerateDataKeyRequest{
		KeyId:             *keyID,
		KeySpec:           spec,
		EncryptionContext: ec,
		UseRecipient:      !*noRecipient,
	}

	// Call GenerateDataKey
	resp, err := client.GenerateDataKey(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: GenerateDataKey failed: %v\n", err)
		os.Exit(1)
	}

	// Output ciphertext and plaintext as JSON (already Base64 strings from KMS)
	printJSON(map[string]string{
		"ciphertext": resp.CiphertextBlob,
		"plaintext":  resp.Plaintext,
	})

	os.Exit(0)
}

// printJSON writes v as a single-line JSON object to stdout.
func printJSON(v map[string]string) {
	b, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to encode output: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
}

func parseCommonFlags(fs *flag.FlagSet) {
	fs.StringVar(&endpoint, "endpoint", "", "KMS service endpoint")
	fs.StringVar(&accessKeyID, "access-key-id", "", "Access Key ID")
	fs.StringVar(&accessKeySecret, "access-key-secret", "", "Access Key Secret")
	fs.StringVar(&securityToken, "security-token", "", "Security Token")
	fs.StringVar(&caCert, "ca-cert", "", "CA certificate file path (PEM format)")
	fs.StringVar(&httpTimeout, "http-timeout", "", "HTTP request timeout (e.g., 30s, 1m)")
}

// valueOrEnv returns the flag value when non-empty, otherwise the value of
// the named environment variable. Explicit flags always take precedence.
func valueOrEnv(flagVal, envName string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv(envName)
}

// resolveCommonEnv fills credential globals from environment variables for
// flags that were omitted. Call after fs.Parse.
func resolveCommonEnv() {
	flagID, flagSecret, flagToken := accessKeyID != "", accessKeySecret != "", securityToken != ""
	accessKeyID = valueOrEnv(accessKeyID, envAccessKeyID)
	accessKeySecret = valueOrEnv(accessKeySecret, envAccessKeySecret)
	securityToken = valueOrEnv(securityToken, envSecurityToken)

	usedFlag := flagID || flagSecret || flagToken
	usedEnv := (!flagID && os.Getenv(envAccessKeyID) != "") ||
		(!flagSecret && os.Getenv(envAccessKeySecret) != "") ||
		(!flagToken && os.Getenv(envSecurityToken) != "")
	if usedFlag && usedEnv {
		fmt.Fprintln(os.Stderr, "Warning: credentials are mixed between command-line flags and "+
			"environment variables; verify they belong to the same credential")
	}
}

func validateConfig() error {
	if endpoint == "" {
		return fmt.Errorf("KMS endpoint is required (--endpoint)")
	}
	if accessKeyID == "" {
		return fmt.Errorf("Access Key ID is required (--access-key-id or env %s)", envAccessKeyID)
	}
	if accessKeySecret == "" {
		return fmt.Errorf("Access Key Secret is required (--access-key-secret or env %s)", envAccessKeySecret)
	}
	return nil
}

func createKMSClient() (kms.Client, error) {
	config := &kms.ClientConfig{
		Endpoint:        endpoint,
		AccessKeyID:     accessKeyID,
		AccessKeySecret: accessKeySecret,
		Attester:        vtpm.NewAttester(),
	}

	if securityToken != "" {
		config.SecurityToken = &securityToken
	}

	if caCert != "" {
		config.CACert = &caCert
	}

	if httpTimeout != "" {
		d, err := time.ParseDuration(httpTimeout)
		if err != nil {
			return nil, fmt.Errorf("invalid --http-timeout value '%s': %v", httpTimeout, err)
		}
		config.HTTPTimeout = d
	}

	return kms.NewClient(config)
}

func parseEncryptionContext(s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	var ctx map[string]string
	if err := json.Unmarshal([]byte(s), &ctx); err != nil {
		return nil, fmt.Errorf("invalid --encryption-context JSON: %v (expected format: '{\"key\":\"value\"}')", err)
	}
	return ctx, nil
}
