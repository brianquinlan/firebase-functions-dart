// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// JWT token verification for Auth Blocking functions.
library;

import 'package:google_cloud_auth/google_cloud_auth.dart';
import 'package:google_cloud_shelf/google_cloud_shelf.dart';
import 'package:http/http.dart' as http;

/// URL to fetch Google's public keys in JWK format for JWT verification.
/// This endpoint returns keys directly as JWKs, no certificate parsing needed.
const _googleJwksUrl = 'https://www.googleapis.com/oauth2/v3/certs';

/// Verifier for Auth Blocking JWT tokens.
///
/// This class handles JWT signature verification and claims validation
/// for Identity Platform blocking functions.
///
/// In production, tokens are verified against Google's public keys.
/// In emulator/debug mode, verification can be skipped.
class AuthBlockingTokenVerifier {
  AuthBlockingTokenVerifier({
    required this.projectId,
    this.isEmulator = false,
    http.Client? httpClient,
  }) : _verifier = IdTokenVerifier(
         jwksUri: Uri.parse(_googleJwksUrl),
         httpClient: httpClient,
       );

  final String projectId;
  final bool isEmulator;

  /// Issuer and audience are validated by [_validateClaims] rather than here,
  /// so that failures carry Firebase-specific messages and so that the
  /// audience can vary per call.
  ///
  /// Public keys are cached inside the verifier according to the endpoint's
  /// HTTP caching headers. The cache belongs to this instance, so separate
  /// verifiers do not share key state.
  final IdTokenVerifier _verifier;

  /// Expected issuer for Auth Blocking tokens.
  String get _expectedIssuer => 'https://securetoken.google.com/$projectId';

  /// Default audience for GCF v1.
  String get _defaultAudience => '$projectId.cloudfunctions.net/';

  /// Verifies an Auth Blocking JWT token and returns the decoded payload.
  ///
  /// If [audience] is provided, it's used for audience validation.
  /// For Cloud Run (GCF v2), pass `"run.app"` as the audience.
  ///
  /// Throws [HttpResponseException] if verification fails.
  Future<Map<String, dynamic>> verifyToken(
    String token, {
    String? audience,
  }) async {
    // In emulator mode, just decode without verification
    if (isEmulator) {
      return _unsafeDecode(token);
    }

    final IdTokenClaims claims;
    try {
      claims = await _verifier.verify(token);
    } on TokenVerificationException catch (e, s) {
      // A key-fetch failure is our problem, not the caller's, so it must not
      // be reported as an authentication failure.
      if (e.reason == TokenVerificationFailure.keyUnavailable) {
        Error.throwWithStackTrace(
          StateError(
            'Failed to fetch Google public keys from $_googleJwksUrl: '
            '${e.message}',
          ),
          s,
        );
      }
      throw HttpResponseException.unauthorized(
        message: _messageFor(e),
        innerError: e,
        innerStack: s,
      );
    }

    final payload = claims.unverifiedPayload;

    // Validate Firebase-specific claims
    _validateClaims(payload, audience);

    return payload;
  }

  /// Maps a verification failure onto this package's existing wording.
  String _messageFor(TokenVerificationException e) => switch (e.reason) {
    TokenVerificationFailure.malformed => 'Invalid JWT format: ${e.message}',
    TokenVerificationFailure.missingKeyId =>
      'Invalid JWT: missing "kid" header or not String',
    TokenVerificationFailure.unknownKeyId => 'Invalid JWT: unknown "kid"',
    TokenVerificationFailure.expired => 'Token has expired',
    TokenVerificationFailure.issuedInFuture => 'Token issued in the future',
    TokenVerificationFailure.missingExpiration =>
      'Token missing expiration claim',
    _ => 'Invalid JWT: ${e.message}',
  };

  /// Decodes a JWT without verification (for emulator mode only).
  Map<String, dynamic> _unsafeDecode(String token) {
    try {
      return JwsParts.parseUnverified(token).payload;
    } on FormatException catch (e, s) {
      throw HttpResponseException.badRequest(
        message: 'Invalid JWT format',
        innerError: e,
        innerStack: s,
      );
    }
  }

  /// Validates JWT claims.
  ///
  /// Expiration and issued-at are checked during signature verification, so
  /// they are deliberately not repeated here.
  void _validateClaims(Map<String, dynamic> payload, String? audience) {
    // Validate issuer
    final iss = payload['iss'] as String?;
    if (iss != _expectedIssuer) {
      throw HttpResponseException.unauthorized(
        message: 'Invalid token issuer. Expected $_expectedIssuer, got $iss',
      );
    }

    // Validate audience.
    //
    // Matching is by substring because the token's audience is the full
    // invocation URL: a GCF v1 token is issued for
    // `https://<region>-<project>.cloudfunctions.net/<name>`, and a Cloud Run
    // token for `https://<service>-<hash>.a.run.app`. Only the project- or
    // platform-identifying fragment is known here.
    final aud = payload['aud'];
    final expectedAudience = audience ?? _defaultAudience;

    bool audienceValid;
    if (aud is String) {
      audienceValid = aud == expectedAudience || aud.contains(expectedAudience);
    } else if (aud is List) {
      audienceValid = aud.any(
        (a) =>
            a == expectedAudience || (a as String).contains(expectedAudience),
      );
    } else {
      audienceValid = false;
    }

    if (!audienceValid) {
      throw HttpResponseException.unauthorized(
        message: 'Invalid token audience. Expected $expectedAudience, got $aud',
      );
    }

    // Validate subject (except for beforeSendEmail/beforeSendSms)
    final eventType = payload['event_type'] as String?;
    if (eventType != 'beforeSendEmail' && eventType != 'beforeSendSms') {
      final sub = payload['sub'] as String?;
      if (sub == null || sub.isEmpty) {
        throw HttpResponseException.unauthorized(
          message: 'Token missing subject claim',
        );
      }
      if (sub.length > 128) {
        throw HttpResponseException.unauthorized(
          message: 'Token subject exceeds 128 characters',
        );
      }
    }
  }
}
