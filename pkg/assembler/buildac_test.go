package assembler

import (
	"context"
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	securityv1alpha1 "github.com/fredericrous/homelab/authelia-oidc-operator/api/v1alpha1"
)

// clientWithAC returns an OIDCClient with an AccessControl spec. A separate
// helper from validation_test.go's oidcClient because we need direct control
// over domain/policy/subjects here.
func clientWithAC(name, domain, policy string, subjects ...string) securityv1alpha1.OIDCClient {
	return securityv1alpha1.OIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns1"},
		Spec: securityv1alpha1.OIDCClientSpec{
			AccessControl: &securityv1alpha1.AccessControlSpec{
				Domain:   domain,
				Policy:   policy,
				Subjects: subjects,
			},
		},
	}
}

func TestBuildAccessControlRules(t *testing.T) {
	a := &Assembler{}

	t.Run("clients without access control are skipped", func(t *testing.T) {
		got := a.buildAccessControlRules([]securityv1alpha1.OIDCClient{
			{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "ns1"}},
		})
		if len(got) != 0 {
			t.Errorf("expected no rules, got %v", got)
		}
	})

	t.Run("default policy is two_factor", func(t *testing.T) {
		got := a.buildAccessControlRules([]securityv1alpha1.OIDCClient{
			clientWithAC("a", "a.test", "", "user:alice"),
		})
		if len(got) != 1 {
			t.Fatalf("expected 1 rule, got %d", len(got))
		}
		if got[0].Policy != "two_factor" {
			t.Errorf("default policy should be two_factor, got %q", got[0].Policy)
		}
	})

	t.Run("single subject becomes scalar; multiple stay a list", func(t *testing.T) {
		got := a.buildAccessControlRules([]securityv1alpha1.OIDCClient{
			clientWithAC("single", "single.test", "one_factor", "user:alice"),
			clientWithAC("many", "many.test", "one_factor", "user:alice", "group:admin"),
		})
		// Rules sort alphabetically by domain.
		byDomain := map[string]AccessControlRule{}
		for _, r := range got {
			byDomain[r.Domain] = r
		}
		if s, ok := byDomain["single.test"].Subject.(string); !ok || s != "user:alice" {
			t.Errorf("single subject should be a string, got %T %v", byDomain["single.test"].Subject, byDomain["single.test"].Subject)
		}
		if l, ok := byDomain["many.test"].Subject.([]string); !ok || !reflect.DeepEqual(l, []string{"user:alice", "group:admin"}) {
			t.Errorf("multi-subject should stay a list, got %T %v", byDomain["many.test"].Subject, byDomain["many.test"].Subject)
		}
	})

	t.Run("wildcards sort after specific domains; specifics alphabetical", func(t *testing.T) {
		got := a.buildAccessControlRules([]securityv1alpha1.OIDCClient{
			clientWithAC("c", "*.daddyshome.fr", "one_factor", "user:x"),
			clientWithAC("a", "zeta.daddyshome.fr", "one_factor", "user:x"),
			clientWithAC("b", "alpha.daddyshome.fr", "one_factor", "user:x"),
		})
		if len(got) != 3 {
			t.Fatalf("expected 3 rules, got %d", len(got))
		}
		// Specific alphabetical first, then wildcard.
		wantOrder := []string{"alpha.daddyshome.fr", "zeta.daddyshome.fr", "*.daddyshome.fr"}
		for i, w := range wantOrder {
			if got[i].Domain != w {
				t.Errorf("rule[%d].Domain = %q, want %q (full order: %v)",
					i, got[i].Domain, w, rulesDomains(got))
			}
		}
	})
}

func rulesDomains(rules []AccessControlRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Domain)
	}
	return out
}

func TestBuildAccessControlRules_PerSubjectRules(t *testing.T) {
	a := &Assembler{}
	oc := clientWithAC("forgejo", "git.test", "two_factor", "group:forgejo-user", "group:lldap_admin")
	oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{
		{Subjects: []string{"user:bot"}, Policy: "one_factor"},
	}
	got := a.buildAccessControlRules([]securityv1alpha1.OIDCClient{oc})
	want := []AccessControlRule{
		{Domain: "git.test", Policy: "one_factor", Subject: "user:bot"},
		{Domain: "git.test", Policy: "two_factor", Subject: []string{"group:forgejo-user", "group:lldap_admin"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rules = %#v, want %#v", got, want)
	}
}

func TestBuildAuthorizationPolicies(t *testing.T) {
	a := &Assembler{}
	plain := clientWithAC("plain", "plain.test", "two_factor", "group:g")
	oc := clientWithAC("forgejo", "git.test", "two_factor", "group:g")
	oc.Spec.ClientID = "forgejo"
	oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{
		{Subjects: []string{"user:bot"}, Policy: "one_factor"},
	}
	got := a.buildAuthorizationPolicies([]securityv1alpha1.OIDCClient{plain, oc})
	if len(got) != 1 {
		t.Fatalf("only the client with rules gets a policy, got %v", got)
	}
	p := got["forgejo_per_subject"]
	if p.DefaultPolicy != "two_factor" || len(p.Rules) != 1 || p.Rules[0].Policy != "one_factor" || !reflect.DeepEqual(p.Rules[0].Subject, [][]string{{"user:bot"}}) {
		t.Errorf("unexpected policy %#v", p)
	}
	if g := a.clientAuthorizationPolicy(&oc.Spec); g != "forgejo_per_subject" {
		t.Errorf("client policy = %q", g)
	}
	if g := a.clientAuthorizationPolicy(&plain.Spec); g != "two_factor" {
		t.Errorf("plain client policy = %q", g)
	}
	oc.Spec.AuthorizationPolicy = "one_factor"
	if g := a.clientAuthorizationPolicy(&oc.Spec); g != "one_factor" {
		t.Errorf("explicit policy must win, got %q", g)
	}
	if got := a.buildAuthorizationPolicies([]securityv1alpha1.OIDCClient{oc}); len(got) != 0 {
		t.Errorf("explicit authorizationPolicy suppresses the generated one, got %v", got)
	}
}

func TestValidateAccessControlSubjects_Rules(t *testing.T) {
	a := &Assembler{}
	oc := clientWithAC("x", "x.test", "two_factor")
	oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{{Subjects: []string{"bot"}, Policy: "one_factor"}}
	if err := a.ValidateAccessControlSubjects([]securityv1alpha1.OIDCClient{oc}); err == nil {
		t.Error("a rule subject without a prefix must be refused")
	}
}

func TestValidateAccessControlSubjects_RuleBypassRefused(t *testing.T) {
	a := &Assembler{}
	oc := clientWithAC("x", "x.test", "two_factor")
	oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{{Subjects: []string{"user:bot"}, Policy: "bypass"}}
	if err := a.ValidateAccessControlSubjects([]securityv1alpha1.OIDCClient{oc}); err == nil {
		t.Error("a bypass rule with subjects must be refused")
	}
}

func TestAssemble_RendersPerSubjectPolicy(t *testing.T) {
	a := &Assembler{}
	oc := clientWithAC("forgejo", "git.test", "two_factor", "group:forgejo-user")
	oc.Spec.ClientID = "forgejo"
	oc.Spec.Public = true
	oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{
		{Subjects: []string{"user:bot"}, Policy: "one_factor"},
	}
	res, err := a.Assemble(context.Background(), []securityv1alpha1.OIDCClient{oc}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		IdentityProviders struct {
			OIDC struct {
				Clients []struct {
					AuthorizationPolicy string `json:"authorization_policy"`
				} `json:"clients"`
				Policies map[string]struct {
					DefaultPolicy string `json:"default_policy"`
					Rules         []struct {
						Policy  string     `json:"policy"`
						Subject [][]string `json:"subject"`
					} `json:"rules"`
				} `json:"authorization_policies"`
			} `json:"oidc"`
		} `json:"identity_providers"`
		AccessControl struct {
			Rules []struct {
				Domain string `json:"domain"`
				Policy string `json:"policy"`
			} `json:"rules"`
		} `json:"access_control"`
	}
	if err := yaml.Unmarshal([]byte(res.ConfigYAML), &cfg); err != nil {
		t.Fatal(err)
	}
	o := cfg.IdentityProviders.OIDC
	if len(o.Clients) != 1 || o.Clients[0].AuthorizationPolicy != "forgejo_per_subject" {
		t.Fatalf("client policy not pointed at the generated one: %s", res.ConfigYAML)
	}
	p := o.Policies["forgejo_per_subject"]
	if p.DefaultPolicy != "two_factor" || len(p.Rules) != 1 || p.Rules[0].Policy != "one_factor" || !reflect.DeepEqual(p.Rules[0].Subject, [][]string{{"user:bot"}}) {
		t.Errorf("rendered policy wrong: %s", res.ConfigYAML)
	}
	if len(cfg.AccessControl.Rules) != 2 || cfg.AccessControl.Rules[0].Policy != "one_factor" {
		t.Errorf("access_control order wrong: %s", res.ConfigYAML)
	}
}

func TestBuildAuthorizationPolicies_Defaults(t *testing.T) {
	a := &Assembler{}
	rule := securityv1alpha1.AccessControlSubjectRule{Subjects: []string{"user:bot"}, Policy: "one_factor"}
	mk := func(policy string, subjects ...string) AuthorizationPolicyEntry {
		oc := clientWithAC("c", "c.test", policy, subjects...)
		oc.Spec.ClientID = "c"
		oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{rule}
		return a.buildAuthorizationPolicies([]securityv1alpha1.OIDCClient{oc})["c_per_subject"]
	}
	if p := mk("one_factor"); p.DefaultPolicy != "one_factor" || len(p.Rules) != 1 {
		t.Errorf("no subjects: client policy is the default, got %#v", p)
	}
	p := mk("one_factor", "group:g")
	want := AuthorizationPolicyRule{Policy: "one_factor", Subject: [][]string{{"group:g"}}}
	if p.DefaultPolicy != "two_factor" || len(p.Rules) != 2 || !reflect.DeepEqual(p.Rules[1], want) {
		t.Errorf("subjects + one_factor: want two_factor default and a fallback rule, got %#v", p)
	}
	if p := mk("deny", "group:g"); p.DefaultPolicy != "two_factor" || len(p.Rules) != 2 || p.Rules[1].Policy != "deny" {
		t.Errorf("subjects + deny, got %#v", p)
	}
}

func TestValidateAccessControlSubjects_EmptyRuleRefused(t *testing.T) {
	a := &Assembler{}
	oc := clientWithAC("x", "x.test", "two_factor")
	oc.Spec.AccessControl.Rules = []securityv1alpha1.AccessControlSubjectRule{{Policy: "one_factor"}}
	if err := a.ValidateAccessControlSubjects([]securityv1alpha1.OIDCClient{oc}); err == nil {
		t.Error("a rule with no subjects must be refused")
	}
}
