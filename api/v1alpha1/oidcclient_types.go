package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// OIDCClientSpec defines the desired state of OIDCClient
type OIDCClientSpec struct {
	// ClientID is the unique identifier for the OIDC client
	// +kubebuilder:validation:Required
	ClientID string `json:"clientId"`

	// ClientName is the display name for the client
	// +optional
	ClientName string `json:"clientName,omitempty"`

	// Public indicates if this is a public client (no client secret required)
	// +optional
	// +kubebuilder:default=false
	Public bool `json:"public,omitempty"`

	// RedirectURIs are the allowed redirect URIs
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	RedirectURIs []string `json:"redirectUris"`

	// Scopes are the allowed scopes
	// +optional
	// +kubebuilder:default={"openid","profile","email","groups"}
	Scopes []string `json:"scopes,omitempty"`

	// ExtraScopes are appended to the default or explicitly provided scopes
	// +optional
	ExtraScopes []string `json:"extraScopes,omitempty"`

	// Audience is the list of allowed audiences for this client
	// +optional
	Audience []string `json:"audience,omitempty"`

	// ResponseTypes are the allowed response types
	// +optional
	// +kubebuilder:default={"code"}
	ResponseTypes []string `json:"responseTypes,omitempty"`

	// GrantTypes are the allowed grant types
	// +optional
	// +kubebuilder:default={"authorization_code"}
	GrantTypes []string `json:"grantTypes,omitempty"`

	// ResponseModes are the allowed response modes
	// +optional
	// +kubebuilder:default={"form_post","query","fragment"}
	ResponseModes []string `json:"responseModes,omitempty"`

	// UserinfoSignedResponseAlg is the algorithm for signing userinfo responses
	// +optional
	// +kubebuilder:default="none"
	UserinfoSignedResponseAlg string `json:"userinfoSignedResponseAlg,omitempty"`

	// AccessTokenSignedResponseAlg is the algorithm for signing access tokens
	// +optional
	AccessTokenSignedResponseAlg string `json:"accessTokenSignedResponseAlg,omitempty"`

	// TokenEndpointAuthMethod is the authentication method for the token endpoint
	// +optional
	// +kubebuilder:default="client_secret_basic"
	// +kubebuilder:validation:Enum=client_secret_basic;client_secret_post;client_secret_jwt;private_key_jwt;none
	TokenEndpointAuthMethod string `json:"tokenEndpointAuthMethod,omitempty"`

	// ConsentMode determines how user consent is handled
	// +optional
	// +kubebuilder:validation:Enum=auto;explicit;implicit;pre-configured
	ConsentMode string `json:"consentMode,omitempty"`

	// AuthorizationPolicy for the client
	// +optional
	// +kubebuilder:validation:Enum=one_factor;two_factor
	AuthorizationPolicy string `json:"authorizationPolicy,omitempty"`

	// ClaimsPolicy is the claims policy for the client
	// +optional
	ClaimsPolicy string `json:"claimsPolicy,omitempty"`

	// SectorIdentifierURI for pairwise subject identifier
	// +optional
	SectorIdentifierURI string `json:"sectorIdentifierUri,omitempty"`

	// PreconfiguredConsentDuration is the duration for pre-configured consent
	// +optional
	PreconfiguredConsentDuration *metav1.Duration `json:"preconfiguredConsentDuration,omitempty"`

	// RequirePKCE indicates if PKCE is required for authorization code flow
	// +optional
	// +kubebuilder:default=false
	RequirePKCE bool `json:"requirePkce,omitempty"`

	// PKCEChallengeMethod is the PKCE challenge method
	// +optional
	// +kubebuilder:default="S256"
	// +kubebuilder:validation:Enum=S256;plain
	PKCEChallengeMethod string `json:"pkceChallengeMethod,omitempty"`

	// SecretRef references an existing secret containing the client secret
	// Required for confidential (non-public) clients
	// +optional
	SecretRef *SecretReference `json:"secretRef,omitempty"`

	// AccessControl defines Authelia access_control rule for this client's domain
	// The operator generates access_control rules from this configuration
	// +optional
	AccessControl *AccessControlSpec `json:"accessControl,omitempty"`
}

// AccessControlSpec defines access control for an OIDC client's domain
type AccessControlSpec struct {
	// Domain this rule applies to (e.g., "grafana.daddyshome.fr")
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Domain string `json:"domain"`

	// Subjects allowed to access this domain
	// Format: "group:groupname" or "user:username"
	// If empty, all authenticated users are allowed per the policy
	// +optional
	Subjects []string `json:"subjects,omitempty"`

	// Policy is the authentication policy for this domain
	// +optional
	// +kubebuilder:validation:Enum=bypass;one_factor;two_factor;deny
	// +kubebuilder:default="two_factor"
	Policy string `json:"policy,omitempty"`

	// Rules are per-subject policies, evaluated in order before the
	// client-wide Subjects/Policy above, which stays the fallback.
	// First match wins in Authelia, so list the narrowest rule first.
	// The same rules become a custom OIDC authorization policy for the
	// client, so they decide the sign-in factor too, unless
	// authorizationPolicy is set explicitly.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	Rules []AccessControlSubjectRule `json:"rules,omitempty"`
}

// AccessControlSubjectRule gives a set of subjects their own policy.
type AccessControlSubjectRule struct {
	// Subjects the rule applies to (OR). Format: "group:groupname" or "user:username"
	// +kubebuilder:validation:MinItems=1
	Subjects []string `json:"subjects"`

	// Policy for these subjects. bypass is not offered: Authelia refuses it on
	// a rule with a subject, and in an OIDC authorization policy.
	// +kubebuilder:validation:Enum=one_factor;two_factor;deny
	Policy string `json:"policy"`
}

// SecretReference references a secret in a namespace
type SecretReference struct {
	// Name of the secret
	// +kubebuilder:validation:Required
	Name string `json:"name"`

	// Namespace of the secret (defaults to the OIDCClient namespace)
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// Key in the secret containing the client secret
	// +optional
	// +kubebuilder:default="client_secret"
	Key string `json:"key,omitempty"`
}

// OIDCClientStatus defines the observed state of OIDCClient
type OIDCClientStatus struct {
	// Ready indicates if the client is ready
	Ready bool `json:"ready,omitempty"`

	// SecretName is the name of the generated/referenced secret
	SecretName string `json:"secretName,omitempty"`

	// LastSyncedAt is the timestamp of the last successful sync
	LastSyncedAt *metav1.Time `json:"lastSyncedAt,omitempty"`

	// Conditions represent the current state of the OIDCClient
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=oidc
// +kubebuilder:printcolumn:name="Client ID",type=string,JSONPath=`.spec.clientId`
// +kubebuilder:printcolumn:name="Ready",type=boolean,JSONPath=`.status.ready`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OIDCClient is the Schema for the oidcclients API
type OIDCClient struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   OIDCClientSpec   `json:"spec,omitempty"`
	Status OIDCClientStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OIDCClientList contains a list of OIDCClient
type OIDCClientList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OIDCClient `json:"items"`
}

func init() {
	SchemeBuilder.Register(&OIDCClient{}, &OIDCClientList{})
}
