package models

import "crypto/sha512"

// knowledgePackageSignatureContext keeps the signature of a knowledge package apart from a
// license module's. An installer package is signed over its bare SHA-512, so only an
// installer whose 93 bytes are this context and a SHA-512 could pass for a package.
const knowledgePackageSignatureContext = "pentagi/knowledge-package/v1\x00"

// KnowledgePackageDigest is the digest the signature of a knowledge package covers:
// SHA-512(context ‖ packageSHA512), where packageSHA512 is the SHA-512 of the plain ZIP.
// The server computes the same digest when it signs; both sides pin the same vectors.
func KnowledgePackageDigest(packageSHA512 []byte) []byte {
	digest := sha512.New()
	digest.Write([]byte(knowledgePackageSignatureContext))
	digest.Write(packageSHA512)
	return digest.Sum(nil)
}
