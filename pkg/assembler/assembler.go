package assembler

import (
	"cmp"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/go-logr/logr"
	"golang.org/x/crypto/pbkdf2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	securityv1alpha1 "github.com/fredericrous/homelab/authelia-oidc-operator/api/v1alpha1"
	operrors "github.com/fredericrous/homelab/authelia-oidc-operator/pkg/errors"
)

// Assembler handles OIDC configuration assembly for Authelia
type Assembler struct {
	Client client.Client
	Log    logr.Logger
}

// NewAssembler creates a new Assembler
func NewAssembler(client client.Client, log logr.Logger) *Assembler {
	return &Assembler{Client: client, Log: log}
}

// ClientEntry represents an OIDC client entry for Authelia configuration
type ClientEntry struct {
	ClientID                     string   `json:"client_id"`
	ClientName                   string   `json:"client_name"`
	ClientSecret                 string   `json:"client_secret,omitempty"`
	Public                       bool     `json:"public,omitempty"`
	AuthorizationPolicy          string   `json:"authorization_policy,omitempty"`
	ClaimsPolicy                 string   `json:"claims_policy,omitempty"`
	ConsentMode                  string   `json:"consent_mode,omitempty"`
	PreconfiguredConsentDuration string   `json:"pre_configured_consent_duration,omitempty"`
	Audience                     []string `json:"audience,omitempty"`
	SectorIdentifierURI          string   `json:"sector_identifier_uri,omitempty"`
	RedirectURIs                 []string `json:"redirect_uris"`
	Scopes                       []string `json:"scopes"`
	ResponseTypes                []string `json:"response_types"`
	GrantTypes                   []string `json:"grant_types"`
	ResponseModes                []string `json:"response_modes"`
	UserinfoSignedResponseAlg    string   `json:"userinfo_signed_response_alg"`
	AccessTokenSignedResponseAlg string   `json:"access_token_signed_response_alg,omitempty"`
	TokenEndpointAuthMethod      string   `json:"token_endpoint_auth_method"`
	RequirePKCE                  bool     `json:"require_pkce,omitempty"`
	PKCEChallengeMethod          string   `json:"pkce_challenge_method,omitempty"`
}

// ClaimsPolicyEntry represents a claims policy entry for Authelia configuration
type ClaimsPolicyEntry struct {
	IDToken       []string       `json:"id_token,omitempty"`
	Userinfo      []string       `json:"userinfo,omitempty"`
	AccessToken   []string       `json:"access_token,omitempty"`
	Introspection []string       `json:"introspection,omitempty"`
	CustomClaims  map[string]any `json:"custom_claims,omitempty"`
}

// ScopeEntry represents a custom scope entry for Authelia configuration
type ScopeEntry struct {
	Claims []string `json:"claims"`
}

// UserAttributeEntry represents a user attribute entry for Authelia configuration
type UserAttributeEntry struct {
	Expression string `json:"expression"`
}

// AccessControlRule represents an access_control rule for Authelia configuration.
//
// Authelia 4.39+ accepts a single key `subject` whose value is either a string
// (single subject) or a list of strings (multiple subjects with OR semantics).
// The legacy `subjects` (plural) key was removed in 4.39 and now produces a
// "configuration key not expected" error. Use `any` so the same field renders
// as either a YAML scalar or a YAML sequence depending on cardinality.
type AccessControlRule struct {
	Domain  string `json:"domain"`
	Policy  string `json:"policy"`
	Subject any    `json:"subject,omitempty"`
}

// AuthorizationPolicyEntry is a custom OIDC authorization policy.
type AuthorizationPolicyEntry struct {
	DefaultPolicy string                    `json:"default_policy"`
	Rules         []AuthorizationPolicyRule `json:"rules"`
}

// AuthorizationPolicyRule is one rule of a custom authorization policy.
type AuthorizationPolicyRule struct {
	Policy  string     `json:"policy"`
	Subject [][]string `json:"subject,omitempty"`
}

// AssemblyResult contains the result of OIDC configuration assembly
type AssemblyResult struct {
	Clients               []ClientEntry
	SkippedClientIDs      []string
	ClaimsPolicies        map[string]ClaimsPolicyEntry
	Scopes                map[string]ScopeEntry
	UserAttributes        map[string]UserAttributeEntry
	AccessControlRules    []AccessControlRule
	AuthorizationPolicies map[string]AuthorizationPolicyEntry
	JWKS                  []map[string]any
	ConfigYAML            string
}

// Default values for OIDC clients
var (
	defaultScopes        = []string{"openid", "profile", "email", "groups"}
	defaultResponseTypes = []string{"code"}
	defaultGrantTypes    = []string{"authorization_code"}
	defaultResponseModes = []string{"form_post", "query", "fragment"}
)

// Assemble processes all OIDCClients, ClaimsPolicies, and UserAttributes
// and assembles the Authelia configuration
func (a *Assembler) Assemble(
	ctx context.Context,
	oidcClients []securityv1alpha1.OIDCClient,
	claimsPolicies []securityv1alpha1.ClaimsPolicy,
	userAttributes []securityv1alpha1.UserAttribute,
	oidcSecrets *corev1.Secret,
) (*AssemblyResult, error) {
	// Validate all references and collisions
	if err := a.validate(oidcClients, claimsPolicies, userAttributes); err != nil {
		return nil, err
	}

	result := &AssemblyResult{
		Clients:               make([]ClientEntry, 0, len(oidcClients)),
		ClaimsPolicies:        a.buildClaimsPolicies(claimsPolicies),
		Scopes:                a.buildScopes(claimsPolicies),
		UserAttributes:        a.buildUserAttributes(userAttributes),
		AccessControlRules:    a.buildAccessControlRules(oidcClients),
		AuthorizationPolicies: a.buildAuthorizationPolicies(oidcClients),
		JWKS:                  a.buildJWKS(oidcSecrets),
	}

	// Build clients (sorted by ClientID for deterministic output)
	sortedClients := slices.Clone(oidcClients)
	slices.SortFunc(sortedClients, func(a, b securityv1alpha1.OIDCClient) int {
		return cmp.Compare(a.Spec.ClientID, b.Spec.ClientID)
	})

	for _, oc := range sortedClients {
		clientSecret, err := a.resolveClientSecret(ctx, &oc)
		if err != nil {
			a.Log.Info("Skipping client with unresolvable secret",
				"clientId", oc.Spec.ClientID, "error", err.Error())
			result.SkippedClientIDs = append(result.SkippedClientIDs, oc.Spec.ClientID)
			continue
		}
		result.Clients = append(result.Clients, a.buildClientEntry(&oc, clientSecret))
	}
	if len(result.SkippedClientIDs) > 0 {
		a.Log.Info("Some clients were skipped due to missing secrets",
			"skipped", result.SkippedClientIDs, "included", len(result.Clients))
	}

	// Build the OIDC configuration section
	configYAML, err := a.buildConfigYAML(result)
	if err != nil {
		return nil, operrors.NewPermanentError("failed to build config YAML", err)
	}
	result.ConfigYAML = configYAML

	return result, nil
}

// validate runs all validation checks
func (a *Assembler) validate(
	oidcClients []securityv1alpha1.OIDCClient,
	claimsPolicies []securityv1alpha1.ClaimsPolicy,
	userAttributes []securityv1alpha1.UserAttribute,
) error {
	validators := []func() error{
		func() error { return a.DetectPolicyNameCollisions(claimsPolicies) },
		func() error { return a.DetectAttributeNameCollisions(userAttributes) },
		func() error { return a.DetectScopeNameCollisions(claimsPolicies) },
		func() error { return a.ValidateClaimsPolicies(claimsPolicies, userAttributes) },
		func() error { return a.ValidateOIDCClientPolicies(oidcClients, claimsPolicies) },
		func() error { return a.ValidateAccessControlSubjects(oidcClients) },
	}

	for _, validate := range validators {
		if err := validate(); err != nil {
			return operrors.NewConfigError(err.Error(), nil)
		}
	}
	return nil
}

// buildUserAttributes transforms UserAttribute CRDs to config entries
func (a *Assembler) buildUserAttributes(attrs []securityv1alpha1.UserAttribute) map[string]UserAttributeEntry {
	result := make(map[string]UserAttributeEntry, len(attrs))
	for i := range attrs {
		attr := &attrs[i]
		result[attr.GetResolvedName()] = UserAttributeEntry{Expression: attr.Spec.Expression}
	}
	return result
}

// buildAccessControlRules transforms OIDCClient access control specs into Authelia rules
func (a *Assembler) buildAccessControlRules(clients []securityv1alpha1.OIDCClient) []AccessControlRule {
	var rules []AccessControlRule

	for _, oc := range clients {
		if oc.Spec.AccessControl == nil {
			continue
		}

		ac := oc.Spec.AccessControl

		// Per-subject rules first: Authelia takes the first match.
		for _, r := range ac.Rules {
			rules = append(rules, AccessControlRule{
				Domain:  ac.Domain,
				Policy:  r.Policy,
				Subject: subjectValue(r.Subjects),
			})
		}

		// The client-wide rule is the fallback. With per-subject rules and no
		// subjects it still renders (policy only), so unlisted users keep it.
		rules = append(rules, AccessControlRule{
			Domain:  ac.Domain,
			Policy:  cmp.Or(ac.Policy, "two_factor"),
			Subject: subjectValue(ac.Subjects),
		})
	}

	// Sort: specific domains before wildcards, then alphabetically
	// Stable: rules of one domain keep their authored order (first match wins).
	slices.SortStableFunc(rules, func(a, b AccessControlRule) int {
		aWild := strings.HasPrefix(a.Domain, "*")
		bWild := strings.HasPrefix(b.Domain, "*")
		if aWild != bWild {
			if aWild {
				return 1 // a (wildcard) goes after b (specific)
			}
			return -1 // a (specific) goes before b (wildcard)
		}
		return cmp.Compare(a.Domain, b.Domain)
	})

	return rules
}

// subjectValue renders Authelia 4.39+'s single `subject` key: a scalar for one
// subject so the YAML stays readable, a list for several, nothing for none.
func subjectValue(subjects []string) any {
	switch len(subjects) {
	case 0:
		return nil
	case 1:
		return subjects[0]
	default:
		return subjects
	}
}

// subjectsOR renders subjects in the canonical documented form of an OIDC
// authorization policy rule: a list of lists, outer OR, inner AND, so each
// subject is its own inner list.
func subjectsOR(subjects []string) [][]string {
	out := make([][]string, 0, len(subjects))
	for _, s := range subjects {
		out = append(out, []string{s})
	}
	return out
}

// buildAuthorizationPolicies renders a custom OIDC authorization policy for
// every client whose accessControl carries per-subject rules. The client's
// authorization_policy decides the sign-in factor, not access_control, so
// without it a one_factor rule would never reach the OIDC flow.
func (a *Assembler) buildAuthorizationPolicies(clients []securityv1alpha1.OIDCClient) map[string]AuthorizationPolicyEntry {
	result := map[string]AuthorizationPolicyEntry{}
	for _, oc := range clients {
		ac := oc.Spec.AccessControl
		if ac == nil || len(ac.Rules) == 0 || oc.Spec.AuthorizationPolicy != "" {
			continue
		}
		// Without subjects the client-wide policy covers everyone; with them
		// it covers only those subjects, and everyone else stays two_factor
		// (what a client without rules gets).
		entry := AuthorizationPolicyEntry{DefaultPolicy: "two_factor"}
		if len(ac.Subjects) == 0 {
			entry.DefaultPolicy = authorizationDefault(ac.Policy)
		}
		for _, r := range ac.Rules {
			entry.Rules = append(entry.Rules, AuthorizationPolicyRule{
				Policy:  r.Policy,
				Subject: subjectsOR(r.Subjects),
			})
		}
		if p := authorizationDefault(ac.Policy); len(ac.Subjects) > 0 && p != "two_factor" {
			entry.Rules = append(entry.Rules, AuthorizationPolicyRule{Policy: p, Subject: subjectsOR(ac.Subjects)})
		}
		result[AuthorizationPolicyName(oc.Spec.ClientID)] = entry
	}
	return result
}

// AuthorizationPolicyName is the custom policy generated for a client.
func AuthorizationPolicyName(clientID string) string {
	return normalizeToSnakeCase(clientID) + "_per_subject"
}

// authorizationDefault maps an access_control policy to one an OIDC policy
// accepts (only one_factor, two_factor and deny exist there).
func authorizationDefault(p string) string {
	switch p {
	case "one_factor", "deny":
		return p
	default:
		return "two_factor"
	}
}

// buildClaimsPolicies transforms ClaimsPolicy CRDs to config entries
func (a *Assembler) buildClaimsPolicies(policies []securityv1alpha1.ClaimsPolicy) map[string]ClaimsPolicyEntry {
	result := make(map[string]ClaimsPolicyEntry, len(policies))
	for i := range policies {
		policy := &policies[i]
		result[policy.GetResolvedName()] = a.buildClaimsPolicyEntry(policy)
	}
	return result
}

// buildScopes extracts custom scopes from ClaimsPolicy CRDs
func (a *Assembler) buildScopes(policies []securityv1alpha1.ClaimsPolicy) map[string]ScopeEntry {
	result := make(map[string]ScopeEntry)
	for i := range policies {
		policy := &policies[i]
		if policy.Spec.CustomScope != nil {
			result[policy.GetScopeName()] = ScopeEntry{Claims: policy.Spec.CustomScope.Claims}
		}
	}
	return result
}

// buildJWKS creates JWKS configuration from secrets
func (a *Assembler) buildJWKS(secrets *corev1.Secret) []map[string]any {
	if secrets == nil {
		return nil
	}

	privateKey := string(secrets.Data["issuer_private_key"])
	if privateKey == "" {
		return nil
	}

	return []map[string]any{{
		"algorithm":         "RS256",
		"use":               "sig",
		"key":               privateKey,
		"certificate_chain": string(secrets.Data["issuer_certificate_chain"]),
	}}
}

// buildClaimsPolicyEntry builds a claims policy entry from a ClaimsPolicy CRD
func (a *Assembler) buildClaimsPolicyEntry(policy *securityv1alpha1.ClaimsPolicy) ClaimsPolicyEntry {
	entry := ClaimsPolicyEntry{
		IDToken:       nonEmpty(policy.Spec.IDToken),
		Userinfo:      nonEmpty(policy.Spec.Userinfo),
		AccessToken:   nonEmpty(policy.Spec.AccessToken),
		Introspection: nonEmpty(policy.Spec.Introspection),
	}

	// CustomClaims are empty maps referencing user attributes
	if len(policy.Spec.CustomClaims) > 0 {
		entry.CustomClaims = make(map[string]any, len(policy.Spec.CustomClaims))
		for _, claim := range policy.Spec.CustomClaims {
			entry.CustomClaims[normalizeToSnakeCase(claim)] = map[string]any{}
		}
	}

	return entry
}

// resolveClientSecret resolves the client secret from secretRef
func (a *Assembler) resolveClientSecret(ctx context.Context, oc *securityv1alpha1.OIDCClient) (string, error) {
	if oc.Spec.Public {
		return "", nil
	}

	if oc.Spec.SecretRef == nil {
		return "", operrors.NewConfigError("confidential client requires secretRef", nil).
			WithContext("clientId", oc.Spec.ClientID).
			WithContext("hint", "use ExternalSecrets to manage the client secret and reference it via secretRef")
	}

	namespace := cmp.Or(oc.Spec.SecretRef.Namespace, oc.Namespace)

	secret := &corev1.Secret{}
	if err := a.Client.Get(ctx, types.NamespacedName{Name: oc.Spec.SecretRef.Name, Namespace: namespace}, secret); err != nil {
		return "", operrors.NewTransientError("failed to get secret", err).
			WithContext("secretName", oc.Spec.SecretRef.Name).
			WithContext("namespace", namespace)
	}

	key := cmp.Or(oc.Spec.SecretRef.Key, "client_secret")
	secretValue, ok := secret.Data[key]
	if !ok {
		return "", operrors.NewConfigError("key not found in secret", nil).
			WithContext("key", key).
			WithContext("secretName", oc.Spec.SecretRef.Name)
	}

	return string(secretValue), nil
}

// buildClientEntry builds a client entry from an OIDCClient
func (a *Assembler) buildClientEntry(oc *securityv1alpha1.OIDCClient, clientSecret string) ClientEntry {
	spec := &oc.Spec

	// Merge scopes with extraScopes, deduplicated
	scopes := orSlice(spec.Scopes, defaultScopes)
	if len(spec.ExtraScopes) > 0 {
		scopes = unique(append(slices.Clone(scopes), spec.ExtraScopes...))
	}

	// Determine token endpoint auth method based on client type
	tokenAuthMethod := spec.TokenEndpointAuthMethod
	if tokenAuthMethod == "" {
		if spec.Public {
			tokenAuthMethod = "none"
		} else {
			tokenAuthMethod = "client_secret_basic"
		}
	}

	// PKCE challenge method only set if PKCE is required
	var pkceChallengeMethod string
	if spec.RequirePKCE {
		pkceChallengeMethod = cmp.Or(spec.PKCEChallengeMethod, "S256")
	}

	entry := ClientEntry{
		ClientID:                  spec.ClientID,
		ClientName:                cmp.Or(spec.ClientName, spec.ClientID),
		Public:                    spec.Public,
		AuthorizationPolicy:       a.clientAuthorizationPolicy(spec),
		RedirectURIs:              spec.RedirectURIs,
		Scopes:                    scopes,
		ResponseTypes:             orSlice(spec.ResponseTypes, defaultResponseTypes),
		GrantTypes:                orSlice(spec.GrantTypes, defaultGrantTypes),
		ResponseModes:             orSlice(spec.ResponseModes, defaultResponseModes),
		UserinfoSignedResponseAlg: cmp.Or(spec.UserinfoSignedResponseAlg, "none"),
		TokenEndpointAuthMethod:   tokenAuthMethod,
		RequirePKCE:               spec.RequirePKCE,
		PKCEChallengeMethod:       pkceChallengeMethod,
		// Optional fields
		ConsentMode:                  spec.ConsentMode,
		ClaimsPolicy:                 spec.ClaimsPolicy,
		SectorIdentifierURI:          spec.SectorIdentifierURI,
		Audience:                     spec.Audience,
		AccessTokenSignedResponseAlg: spec.AccessTokenSignedResponseAlg,
	}

	if spec.PreconfiguredConsentDuration != nil {
		entry.PreconfiguredConsentDuration = spec.PreconfiguredConsentDuration.Duration.String()
	}

	if !spec.Public && clientSecret != "" {
		entry.ClientSecret = hashSecretPBKDF2(clientSecret, spec.ClientID)
	}

	return entry
}

// buildConfigYAML builds the Authelia OIDC configuration YAML
func (a *Assembler) buildConfigYAML(result *AssemblyResult) (string, error) {
	oidcConfig := map[string]any{
		"clients": result.Clients,
	}

	// Only add non-empty maps
	if len(result.ClaimsPolicies) > 0 {
		oidcConfig["claims_policies"] = result.ClaimsPolicies
	}
	if len(result.AuthorizationPolicies) > 0 {
		oidcConfig["authorization_policies"] = result.AuthorizationPolicies
	}
	if len(result.Scopes) > 0 {
		oidcConfig["scopes"] = result.Scopes
	}
	if len(result.JWKS) > 0 {
		oidcConfig["jwks"] = result.JWKS
	}

	config := map[string]any{
		"identity_providers": map[string]any{
			"oidc": oidcConfig,
		},
	}

	if len(result.UserAttributes) > 0 {
		config["definitions"] = map[string]any{
			"user_attributes": result.UserAttributes,
		}
	}

	// Add access_control rules if any OIDCClients define them
	if len(result.AccessControlRules) > 0 {
		config["access_control"] = map[string]any{
			"rules": result.AccessControlRules,
		}
	}

	yamlBytes, err := yaml.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("failed to marshal config: %w", err)
	}

	return string(yamlBytes), nil
}

// Crypt-style base64 encoding used by Authelia's go-crypt library
// Uses ./ instead of +/ at positions 62-63
var phcB64Encoding = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./").WithPadding(base64.NoPadding)

// hashSecretPBKDF2 hashes a secret using PBKDF2-SHA512 in Authelia's expected format
func hashSecretPBKDF2(secret, clientID string) string {
	const iterations = 310000

	// Derive salt deterministically from clientId
	saltHash := sha512.Sum512([]byte("authelia-oidc-salt:" + clientID))
	saltBytes := saltHash[:16]

	hash := pbkdf2.Key([]byte(secret), saltBytes, iterations, 64, sha512.New)

	return fmt.Sprintf("$pbkdf2-sha512$%d$%s$%s",
		iterations,
		phcB64Encoding.EncodeToString(saltBytes),
		phcB64Encoding.EncodeToString(hash),
	)
}

// unique returns a deduplicated slice preserving order
func unique[T comparable](items []T) []T {
	seen := make(map[T]struct{}, len(items))
	result := make([]T, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}
	return result
}

// nonEmpty returns nil if the slice is empty, otherwise returns the slice
func nonEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

// orSlice returns the first non-empty slice, similar to cmp.Or but for slices
func orSlice[T any](slices ...[]T) []T {
	for _, s := range slices {
		if len(s) > 0 {
			return s
		}
	}
	return nil
}

// clientAuthorizationPolicy picks the client's OIDC policy: the explicit one,
// else the generated per-subject one, else two_factor.
func (a *Assembler) clientAuthorizationPolicy(spec *securityv1alpha1.OIDCClientSpec) string {
	if spec.AuthorizationPolicy != "" {
		return spec.AuthorizationPolicy
	}
	if spec.AccessControl != nil && len(spec.AccessControl.Rules) > 0 {
		return AuthorizationPolicyName(spec.ClientID)
	}
	return "two_factor"
}
