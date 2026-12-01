// SPDX-FileCopyrightText: 2025 Comcast Cable Communications Management, LLC
// SPDX-License-Identifier: Apache-2.0

package securly

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecoderKeyOptions(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pub, err := jwk.FromRaw(priv.Public())
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.ES256))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))

	signed, err := Message{Payload: []byte("Hello, world.")}.Sign(
		SignWithKey(jwa.ES256, priv),
	)
	require.NoError(t, err)

	t.Run("WithKeySet", func(t *testing.T) {
		msg, err := Decode(signed, WithKeySet(set, jws.WithUseDefault(true)))
		require.NoError(t, err)
		assert.Equal(t, []byte("Hello, world."), msg.Payload)
	})

	t.Run("WithKeySet and WithKeyUsed", func(t *testing.T) {
		var used any
		msg, err := Decode(signed,
			WithKeySet(set, jws.WithUseDefault(true)),
			WithKeyUsed(&used),
		)
		require.NoError(t, err)
		assert.Equal(t, []byte("Hello, world."), msg.Payload)
		assert.NotNil(t, used)
	})

	t.Run("WithKeySet without a kid fails", func(t *testing.T) {
		_, err := Decode(signed, WithKeySet(set))
		assert.Error(t, err)
	})
}

func TestWithVerifyAuto(t *testing.T) {
	// A nil fetcher still produces a usable option; it counts as a source of
	// trust, so the decoder is valid.
	d, err := NewDecoder(WithVerifyAuto(nil))
	require.NoError(t, err)
	assert.Len(t, d.verifyOpts, 1)
}
