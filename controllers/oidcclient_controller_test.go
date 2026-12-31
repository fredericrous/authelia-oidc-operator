package controllers

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	securityv1alpha1 "github.com/fredericrous/homelab/authelia-oidc-operator/api/v1alpha1"
)

var _ = Describe("OIDCClient Controller Integration", func() {
	const (
		// Each reconcile hashes every client secret with PBKDF2-SHA512 at
		// 310,000 iterations (pkg/assembler), one after another, so a
		// reconcile's time grows with the clients the earlier specs left
		// behind. Under host load and -race the old 10 s limit failed 20 of 20
		// runs; the slowest wait over 5 runs under the same load was 16.6 s, so
		// 60 s is over twice that (tests.holds-under-load). A passing wait
		// returns as soon as its condition holds. 60 s is also past the 30 s
		// the controller waits before it requeues a failed write.
		timeout  = time.Second * 60
		interval = time.Millisecond * 250
	)

	Context("When creating an OIDCClient", func() {
		It("Should create the client and update status", func() {
			By("Creating a secret for the client")
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-client-secret",
					Namespace: "authelia",
				},
				StringData: map[string]string{
					"client_secret": "test-secret-value",
				},
			}
			Expect(k8sClient.Create(ctx, secret)).Should(Succeed())

			By("Creating a new OIDCClient")
			oidcClient := &securityv1alpha1.OIDCClient{
				TypeMeta: metav1.TypeMeta{
					APIVersion: "security.homelab.io/v1alpha1",
					Kind:       "OIDCClient",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-client",
					Namespace: "authelia",
				},
				Spec: securityv1alpha1.OIDCClientSpec{
					ClientID:     "test-client-id",
					ClientName:   "Test Client",
					RedirectURIs: []string{"https://app.example.com/callback"},
					SecretRef: &securityv1alpha1.SecretReference{
						Name: "test-client-secret",
						Key:  "client_secret",
					},
				},
			}
			Expect(k8sClient.Create(ctx, oidcClient)).Should(Succeed())

			By("Checking the OIDCClient was created")
			createdClient := &securityv1alpha1.OIDCClient{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      "test-client",
					Namespace: "authelia",
				}, createdClient)
				return err == nil
			}, timeout, interval).Should(BeTrue())

			Expect(createdClient.Spec.ClientID).Should(Equal("test-client-id"))
			Expect(createdClient.Spec.RedirectURIs).Should(ContainElement("https://app.example.com/callback"))

			By("Checking the status is eventually updated")
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      "test-client",
					Namespace: "authelia",
				}, createdClient)
				if err != nil {
					return false
				}
				return createdClient.Status.Ready
			}, timeout, interval).Should(BeTrue())
		})

		It("Should handle client with secret reference", func() {
			By("Creating a secret for the client")
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-client-secret",
					Namespace: "authelia",
				},
				StringData: map[string]string{
					"client_secret": "super-secret-value",
				},
			}
			Expect(k8sClient.Create(ctx, secret)).Should(Succeed())

			By("Creating an OIDCClient with secret reference")
			oidcClient := &securityv1alpha1.OIDCClient{
				TypeMeta: metav1.TypeMeta{
					APIVersion: "security.homelab.io/v1alpha1",
					Kind:       "OIDCClient",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "client-with-secret",
					Namespace: "authelia",
				},
				Spec: securityv1alpha1.OIDCClientSpec{
					ClientID:     "client-with-secret-id",
					ClientName:   "Client With Secret",
					RedirectURIs: []string{"https://app2.example.com/callback"},
					SecretRef: &securityv1alpha1.SecretReference{
						Name: "my-client-secret",
						Key:  "client_secret",
					},
				},
			}
			Expect(k8sClient.Create(ctx, oidcClient)).Should(Succeed())

			By("Checking the OIDCClient status is Ready")
			createdClient := &securityv1alpha1.OIDCClient{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      "client-with-secret",
					Namespace: "authelia",
				}, createdClient)
				if err != nil {
					return false
				}
				return createdClient.Status.Ready
			}, timeout, interval).Should(BeTrue())
		})

		It("Should handle public clients without secrets", func() {
			By("Creating a public OIDCClient")
			oidcClient := &securityv1alpha1.OIDCClient{
				TypeMeta: metav1.TypeMeta{
					APIVersion: "security.homelab.io/v1alpha1",
					Kind:       "OIDCClient",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "public-client",
					Namespace: "authelia",
				},
				Spec: securityv1alpha1.OIDCClientSpec{
					ClientID:     "public-client-id",
					ClientName:   "Public Client",
					Public:       true,
					RedirectURIs: []string{"https://spa.example.com/callback"},
				},
			}
			Expect(k8sClient.Create(ctx, oidcClient)).Should(Succeed())

			By("Checking the public client is Ready")
			createdClient := &securityv1alpha1.OIDCClient{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      "public-client",
					Namespace: "authelia",
				}, createdClient)
				if err != nil {
					return false
				}
				return createdClient.Status.Ready
			}, timeout, interval).Should(BeTrue())

			Expect(createdClient.Spec.Public).Should(BeTrue())
		})
	})

	Context("When updating an OIDCClient", func() {
		It("Should reconcile on updates", func() {
			By("Creating a secret for the update test client")
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "update-test-secret",
					Namespace: "authelia",
				},
				StringData: map[string]string{
					"client_secret": "update-test-secret-value",
				},
			}
			Expect(k8sClient.Create(ctx, secret)).Should(Succeed())

			By("Creating an OIDCClient")
			oidcClient := &securityv1alpha1.OIDCClient{
				TypeMeta: metav1.TypeMeta{
					APIVersion: "security.homelab.io/v1alpha1",
					Kind:       "OIDCClient",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "update-test-client",
					Namespace: "authelia",
				},
				Spec: securityv1alpha1.OIDCClientSpec{
					ClientID:     "update-test-id",
					ClientName:   "Update Test Client",
					RedirectURIs: []string{"https://app3.example.com/callback"},
					SecretRef: &securityv1alpha1.SecretReference{
						Name: "update-test-secret",
						Key:  "client_secret",
					},
				},
			}
			Expect(k8sClient.Create(ctx, oidcClient)).Should(Succeed())

			By("Waiting for Ready status")
			createdClient := &securityv1alpha1.OIDCClient{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      "update-test-client",
					Namespace: "authelia",
				}, createdClient)
				if err != nil {
					return false
				}
				return createdClient.Status.Ready
			}, timeout, interval).Should(BeTrue())

			By("Updating the redirect URIs")
			// Re-read and retry on conflict: the controller writes this object's
			// status (Ready, LastSyncedAt) on every reconcile, and a second
			// reconcile (a late-handled event from the Secret watch, since the
			// Secret is created just before the client) can land between the Get
			// above and this Update. A bare Update of that copy then fails with
			// "the object has been modified", one of the three failures f444 found.
			key := types.NamespacedName{Name: "update-test-client", Namespace: "authelia"}
			newURI := "https://app3-new.example.com/callback"
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				latest := &securityv1alpha1.OIDCClient{}
				if err := k8sClient.Get(ctx, key, latest); err != nil {
					return err
				}
				latest.Spec.RedirectURIs = append(latest.Spec.RedirectURIs, newURI)
				return k8sClient.Update(ctx, latest)
			})).Should(Succeed())

			By("Verifying the update was applied")
			updatedClient := &securityv1alpha1.OIDCClient{}
			Eventually(func() int {
				err := k8sClient.Get(ctx, key, updatedClient)
				if err != nil {
					return 0
				}
				return len(updatedClient.Spec.RedirectURIs)
			}, timeout, interval).Should(Equal(2))

			By("Verifying the controller reconciled the update into the Authelia config")
			Eventually(func(g Gomega) {
				cm := &corev1.ConfigMap{}
				g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "authelia-config", Namespace: "authelia"}, cm)).To(Succeed())
				g.Expect(cm.Data["configuration.yml"]).To(ContainSubstring(newURI))
			}, timeout, interval).Should(Succeed())
		})
	})
})
