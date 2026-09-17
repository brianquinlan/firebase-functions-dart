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

// IMPORTANT: this keypair has been specifically generated for this test suite.

// ignore_for_file: invalid_use_of_internal_member

import 'dart:convert';
import 'dart:typed_data';

import 'package:firebase_admin_sdk/auth.dart';
import 'package:firebase_admin_sdk/firebase_admin_sdk.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:webcrypto/webcrypto.dart';

// Test RSA private key — generated specifically for this test suite, not for
// production use. The matching self-signed X.509 certificate below was
// generated with: openssl req -new -x509 -key <key> -days 36500 -subj "/CN=test"
//
// Stored as PKCS#8 ("BEGIN PRIVATE KEY") rather than PKCS#1 because that is
// the only RSA private key encoding Web Crypto can import.
const mockPrivateKeyPem = '''
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDrGStjunG9rMwM
B6w+1GqydA37s2/VugJB4U/5yuAktk32CcO+qIMIio86/Sn+frzuekSnV4YMlwv9
nEr/BdCq+ifBR5PBmeCUpJEvpbvrNfJiIVqJtUt0eCD8ohSuWiRLz+lZsWQjuSJ1
5OBCn7W+HeNRx2mrjq1q0+8g3NkSPnGtX/Y1LPIFIw0+tewwST1wSHx7caSAa6K0
dV8unkzgr93fV7OgG3V1mO3EpLskj44fJrkL1nbTwGWVk2SVQREryVLDQQbXLVVq
EyXiYGkql+zCrUPKy/0k+/eEwRa39LjzriV3E3hUTkzowHyFYU+r5/hRjsyE2R5h
w1/KqAzFAgMBAAECggEAOanWQSNJY57++1JkdpKuSu/5QAvOeesiQ5tqfNe8a3TF
oXvapah6Xz1xDSRsSO44E/wsW6k1iWABAmbz5CI+gLlTx+3w+VLvSTYmIDwz3+i+
9z+8D7vGcp5GZQCyNuOINIod77B5YeO2ZplJQj4fGy8Egxn4uqoHsgSiifpxSa5L
5MEZ4G09RmTC2OHMBd7LL3E0qMQn3g1w9Gh8gEg8ZcyuhzZ9p9tWyv5ar3fWh+Jw
8SmNF34kuSiMepyr9pjWwhaljA3G7qMX2yYqxRS2vCxAvqze/HCS4p3dfReESAlJ
AHGRjjQEsUwsVHSCahXPDf4618RqAyJfPJtIBhsWTwKBgQD3iVxbM4YZSKOlBAoH
Bw0Gj+S9xDqH00aUntlR64DIgirhpHEYUFXJaeko4ULvLCw16hq0tddOJN7perQk
GS6ndZmS2w17UEjZHWRfo8cdgFUwpcDTa1e4YA1qqD8D5lgDZUw91xFM2GBeCwme
PuZwMIod09hAe8sapTlZEDXzlwKBgQDzIvBtvqhndi0xsFhhrLS7eKqU3vgZaovA
sfZmi9AhadVhthQ2Yk1NWGQeVKFdYreoo5inborrssEhFhFqx4gfh72E9E7LW+yX
h2SZ3wUl+GzHxZelrf/ekfD2GZuGaGGNUugAG1ArGMsNrjfSaLeMWBw3vKfoHiqS
Wk7qWameAwKBgHwEA5Nlsu+D5wjLh0KSE8KP4Of6IeDexuO62eIi/Ph3zogR3N9z
kCdCup/Si7hMBzJTwWF8IQxziIKtCQd03lzjnDdpK832ISk1go4v/ZgYLZYb1QmX
I/Gpnc8rz7ZidwHshFAPKgm39j/ng8AWf1kB2JCtDBDydIU69gpbBsytAoGACF6b
iCuYAHfA9oTrhfE8B3gP5zAFulpAlVGK+dy2PXA3ODXcXELmBlOUnrarF1velp+L
Ebhsb9CndUwdLV/Q/8TccUc3ryhq7Ixsmh9jPftfQ0E6ByoGNNMxSEd5YxcUxJim
A9rs147y7nWg1k1khCBEWGbWINdo/8C8FrUfcaECgYEAoZxT5zDl3H2N/gOPdd5y
GSeuXloN0rkU2sgLggnbQDg3dL5ZDVxC5E5CMk0f0BIpOaa6yUUlllwFfnJuev0S
DcxR4LJqu7UJJa5usqtoyjvWaDNN7Fk61XmeVzn4YoqGQL9Wnlk0TTiR1P7fl4xl
RNu/X93djlPNQgZ3pDC0+0w=
-----END PRIVATE KEY-----
''';

// Self-signed X.509 certificate for [mockPrivateKeyPem].
const mockCertPem = '''
-----BEGIN CERTIFICATE-----
MIIDATCCAemgAwIBAgIUdpnWgxIuEG62mljLvQfgWGGeeMYwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAgFw0yNjA1MDYxNDU5NDBaGA8yMTI2MDQxMjE0
NTk0MFowDzENMAsGA1UEAwwEdGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
AQoCggEBAOsZK2O6cb2szAwHrD7UarJ0Dfuzb9W6AkHhT/nK4CS2TfYJw76ogwiK
jzr9Kf5+vO56RKdXhgyXC/2cSv8F0Kr6J8FHk8GZ4JSkkS+lu+s18mIhWom1S3R4
IPyiFK5aJEvP6VmxZCO5InXk4EKftb4d41HHaauOrWrT7yDc2RI+ca1f9jUs8gUj
DT617DBJPXBIfHtxpIBrorR1Xy6eTOCv3d9Xs6AbdXWY7cSkuySPjh8muQvWdtPA
ZZWTZJVBESvJUsNBBtctVWoTJeJgaSqX7MKtQ8rL/ST794TBFrf0uPOuJXcTeFRO
TOjAfIVhT6vn+FGOzITZHmHDX8qoDMUCAwEAAaNTMFEwHQYDVR0OBBYEFAIv6+5g
m6TTzkNJKQpCWcG1uCDfMB8GA1UdIwQYMBaAFAIv6+5gm6TTzkNJKQpCWcG1uCDf
MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBANLHD5ToQ/AuYPFJ
rnW5sg+I0Mnpj/vAUVXCF7I98dQgnIUXB4t/h7Ir5Oz4JUP6d2koih5eSi+71ROm
ehcH2txvuvg90i0cnT9oGbaWEvK5m8+axn14uSqfk/tX0EcRZT5WjwAT+m1TPCUs
+EuukhZoAIsJXlcFwo9oKNsIUGMoy4+WmHFWatUpeW2fQo2j5f2tsMXgCBUQZgQd
1dc6ijlMcB5ymzGsYaCKTKCTdU+8tN6/QEh1WTGpesjYou0nhYVCzS/mk0GJ+RLk
EnxlzPPcXzRpTBkH98NpaLYHlRmaU5BSZIwyMLQ3Zsil82b4NcrSu99bB+0OCYY3
x5Y7CG0=
-----END CERTIFICATE-----
''';

const mockProjectId = 'test-project';

/// Key ID used when minting test tokens — must match the key in the mock
/// certificate response returned by the [mockCertUrl] interceptor.
const mockCertKid = 'test-key-1';

/// The Google X.509 certificate endpoint that `dart_firebase_admin` fetches
/// public keys from during ID token verification.
const mockCertUrl =
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

/// Returns an [http.Client] that intercepts [mockCertUrl] and responds with
/// the test X.509 certificate keyed by [mockCertKid].
http.Client mockFetchPublicKeysClient() {
  return MockClient((request) async {
    if (request.url.toString() == mockCertUrl) {
      return http.Response(
        jsonEncode({mockCertKid: mockCertPem}),
        200,
        headers: {'cache-control': 'public, max-age=3600'},
      );
    }
    return http.Response('Not found', 404);
  });
}

/// Creates a [FirebaseApp] wired to a mock certificate HTTP client and
/// registers a matching [Auth] instance against it.
///
/// Returns both so callers can pass `app` to `runFunctionsTest` and `auth`
/// to `extractAuthToken` directly.
///
/// Remember to call `FirebaseApp.deleteApp(app)` in `tearDown`.
({FirebaseApp app, Auth auth}) createMockAuthApp({String? appName}) {
  final name = appName ?? 'mock-auth-${DateTime.now().microsecondsSinceEpoch}';

  final app = FirebaseApp.initializeApp(
    name: name,
    options: AppOptions(
      credential: Credential.fromServiceAccountParams(
        privateKey: mockPrivateKeyPem,
        email: 'test@$mockProjectId.iam.gserviceaccount.com',
        projectId: mockProjectId,
      ),
      projectId: mockProjectId,
    ),
  );

  final tokenVerifier = FirebaseTokenVerifier(
    clientCertUrl: Uri.parse(mockCertUrl),
    issuer: Uri.parse('https://securetoken.google.com/'),
    tokenInfo: FirebaseTokenInfo(
      url: Uri.parse(
        'https://firebase.google.com/docs/auth/admin/verify-id-tokens',
      ),
      verifyApiName: 'verifyIdToken()',
      jwtName: 'Firebase ID token',
      shortName: 'ID token',
      expiredErrorCode: AuthClientErrorCode.idTokenExpired,
    ),
    app: app,
    httpClient: mockFetchPublicKeysClient(),
  );

  final auth = Auth.internal(app, idTokenVerifier: tokenVerifier);
  return (app: app, auth: auth);
}

/// Mints a real RS256-signed Firebase ID token using [mockPrivateKeyPem].
Future<String> mintIdToken({
  String uid = 'test-uid',
  int? exp,
  int? iat,
  String? projectId,
  String kid = mockCertKid,
  Map<String, dynamic> extraClaims = const {},
}) async {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  final project = projectId ?? mockProjectId;

  final payload = {
    'iss': 'https://securetoken.google.com/$project',
    'aud': project,
    'auth_time': now,
    'uid': uid,
    'sub': uid,
    'iat': iat ?? now,
    'exp': exp ?? (now + 3600),
    'firebase': {
      'identities': <String, dynamic>{},
      'sign_in_provider': 'custom',
    },
    ...extraClaims,
  };

  String segment(Map<String, dynamic> json) =>
      base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

  final signingInput =
      '${segment({'alg': 'RS256', 'typ': 'JWT', 'kid': kid})}'
      '.${segment(payload)}';

  final key = await RsassaPkcs1V15PrivateKey.importPkcs8Key(
    _pemToDer(mockPrivateKeyPem),
    Hash.sha256,
  );
  final signature = await key.signBytes(ascii.encode(signingInput));

  return '$signingInput.${base64Url.encode(signature).replaceAll('=', '')}';
}

/// Strips the PEM armor from [pem] and decodes the enclosed DER bytes.
Uint8List _pemToDer(String pem) => base64.decode(
  pem
      .split('\n')
      .where((line) => !line.startsWith('-----') && line.isNotEmpty)
      .join(),
);

/// Flips the last character of a JWT signature to produce an invalid token.
String tamperToken(String token) {
  final parts = token.split('.');
  final sig = parts[2];
  final tampered = sig.endsWith('A')
      ? '${sig.substring(0, sig.length - 1)}B'
      : '${sig.substring(0, sig.length - 1)}A';
  return '${parts[0]}.${parts[1]}.$tampered';
}
