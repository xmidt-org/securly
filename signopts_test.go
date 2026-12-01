// SPDX-FileCopyrightText: 2024 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package securly

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignWithX509(t *testing.T) {
	chain := mustGenerateCertChain([]string{"1.2.100"})

	tests := []struct {
		name    string
		alg     jwa.SignatureAlgorithm
		private any
		certs   []*x509.Certificate
		err     bool
	}{
		{
			name:    "valid ES256 key and chain",
			alg:     jwa.ES256,
			private: chain.Leaf().Private,
			certs:   chain.Included(),
		}, {
			name:    "invalid symmetric key",
			alg:     jwa.HS256,
			private: chain.Leaf().Private,
			certs:   chain.Included(),
			err:     true,
		}, {
			name:    "none algorithm",
			alg:     jwa.NoSignature,
			private: chain.Leaf().Private,
			certs:   chain.Included(),
			err:     true,
		}, {
			name:    "no certificates",
			alg:     jwa.ES256,
			private: chain.Leaf().Private,
			err:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opt := SignWithX509Chain(tt.alg, tt.private, tt.certs)

			assert.NotNil(t, opt)

			var enc Signer
			err := opt.apply(&enc)

			if tt.err {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestSignWithKey(t *testing.T) {
	// Generate test keys
	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tests := []struct {
		name       string
		alg        jwa.SignatureAlgorithm
		privateKey any
		err        bool
	}{
		{
			name:       "valid RS256 key",
			alg:        jwa.RS256,
			privateKey: rsaPrivateKey,
		}, {
			name:       "none algorithm is rejected",
			alg:        jwa.NoSignature,
			privateKey: rsaPrivateKey,
			err:        true,
		}, {
			name:       "symmetric algorithm is rejected",
			alg:        jwa.HS256,
			privateKey: []byte("secret"),
			err:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opt := SignWithKey(tt.alg, tt.privateKey)

			assert.NotNil(t, opt)

			var enc Signer
			err := opt.apply(&enc)

			if tt.err {
				require.ErrorIs(t, err, ErrInvalidSignAlg)
				assert.Nil(t, enc.key)
				return
			}

			require.NoError(t, err)
			assert.NotNil(t, enc.key)
		})
	}
}

func TestValidateSigAlg(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tests := []struct {
		name      string
		opts      []SignOption
		expectErr bool
	}{
		{name: "key set", opts: []SignOption{SignWithKey(jwa.RS256, rsaKey)}},
		{name: "no signature works", opts: []SignOption{NoSignature()}},
		{
			name:      "no signature with a key",
			opts:      []SignOption{NoSignature(), SignWithKey(jwa.RS256, rsaKey)},
			expectErr: true,
		}, {
			name:      "missing key",
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewSigner(tt.opts...)
			if tt.expectErr {
				assert.ErrorIs(t, err, ErrInvalidSignAlg)
				return
			}

			assert.NoError(t, err)
		})
	}
}
