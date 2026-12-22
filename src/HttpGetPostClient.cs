using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Crestron.SimplSharp;

namespace CrestronHttpClientGetPostLib
{
    public delegate void ReceiveDataDelegate(SimplSharpString responseData);
    public delegate void StatusDelegate(ushort statusCode);

    public class HttpClientGetPost
    {
        private readonly HttpClient _httpClient;
        private string _baseUrl;
        private string _username = string.Empty;
        private string _password = string.Empty;
        private int _nonceCount = 0;

        public ReceiveDataDelegate OnReceiveData { get; set; }
        public StatusDelegate OnStatusChanged { get; set; }

        public HttpClientGetPost()
        {
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (sender, cert, chain, sslPolicyErrors) => true
            };

            _httpClient = new HttpClient(handler);
            _httpClient.Timeout = TimeSpan.FromSeconds(5);
        }

        public void Initialize(string ip, ushort port)
        {
            string cleanIp = ip != null ? ip.Trim() : string.Empty;
            string scheme = (port == 443) ? "https" : "http";
            _baseUrl = $"{scheme}://{cleanIp}:{port}";
        }

        // Works for both Basic and Digest Auth automatically based on server challenge
        public void SetAuth(string username, string password)
        {
            _username = username != null ? username.Trim() : string.Empty;
            _password = password != null ? password : string.Empty;
            _nonceCount = 0;
        }

        // Kept for backwards compatibility if you already wired SetBasicAuth in SIMPL+
        public void SetBasicAuth(string username, string password)
        {
            SetAuth(username, password);
        }

        public void SendRequest(string endpoint, string body)
        {
            if (string.IsNullOrEmpty(_baseUrl) || string.IsNullOrEmpty(endpoint)) return;

            Task.Run(async () =>
            {
                try
                {
                    string cleanEndpoint = endpoint.Trim();
                    HttpMethod method = HttpMethod.Post;

                    if (cleanEndpoint.StartsWith("GET ", StringComparison.OrdinalIgnoreCase))
                    {
                        method = HttpMethod.Get;
                        cleanEndpoint = cleanEndpoint.Substring(4).Trim();
                    }
                    else if (cleanEndpoint.StartsWith("POST ", StringComparison.OrdinalIgnoreCase))
                    {
                        method = HttpMethod.Post;
                        cleanEndpoint = cleanEndpoint.Substring(5).Trim();
                    }

                    if (!cleanEndpoint.StartsWith("/"))
                    {
                        cleanEndpoint = "/" + cleanEndpoint;
                    }

                    string targetUrl = _baseUrl + cleanEndpoint;

                    // 1. Send initial request (unauthenticated)
                    HttpResponseMessage response;
                    using (var initialReq = BuildRequest(method, targetUrl, body, null))
                    {
                        response = await _httpClient.SendAsync(initialReq);
                    }

                    // 2. If 401 Unauthorized and we have credentials, handle Basic or Digest challenge
                    if (response.StatusCode == HttpStatusCode.Unauthorized && !string.IsNullOrEmpty(_username))
                    {
                        AuthenticationHeaderValue authHeader = null;

                        foreach (var challenge in response.Headers.WwwAuthenticate)
                        {
                            if (challenge.Scheme.Equals("Digest", StringComparison.OrdinalIgnoreCase))
                            {
                                string digestValue = BuildDigestHeader(
                                    method.Method,
                                    cleanEndpoint,
                                    challenge.Parameter);

                                if (!string.IsNullOrEmpty(digestValue))
                                {
                                    authHeader = new AuthenticationHeaderValue("Digest", digestValue);
                                    break;
                                }
                            }
                            else if (challenge.Scheme.Equals("Basic", StringComparison.OrdinalIgnoreCase))
                            {
                                string base64Creds = Convert.ToBase64String(
                                    Encoding.ASCII.GetBytes($"{_username}:{_password}"));
                                authHeader = new AuthenticationHeaderValue("Basic", base64Creds);
                                break;
                            }
                        }

                        if (authHeader != null)
                        {
                            response.Dispose();
                            using (var retryReq = BuildRequest(method, targetUrl, body, authHeader))
                            {
                                response = await _httpClient.SendAsync(retryReq);
                            }
                        }
                    }

                    if (OnStatusChanged != null)
                    {
                        OnStatusChanged((ushort)response.StatusCode);
                    }

                    string responseString = await response.Content.ReadAsStringAsync();
                    if (OnReceiveData != null && !string.IsNullOrEmpty(responseString))
                    {
                        OnReceiveData((SimplSharpString)responseString);
                    }

                    response.Dispose();
                }
                catch (Exception ex)
                {
                    CrestronConsole.PrintLine("HTTP Request Error [{0}]: {1}", _baseUrl, ex.Message);
                    if (OnStatusChanged != null) OnStatusChanged(500);
                }
            });
        }

        private HttpRequestMessage BuildRequest(HttpMethod method, string url, string body, AuthenticationHeaderValue authHeader)
        {
            var req = new HttpRequestMessage(method, url);

            if (method == HttpMethod.Post && !string.IsNullOrEmpty(body))
            {
                req.Content = new StringContent(body, Encoding.UTF8, "application/x-www-form-urlencoded");
            }

            if (authHeader != null)
            {
                req.Headers.Authorization = authHeader;
            }

            return req;
        }

        private string BuildDigestHeader(string httpMethod, string uri, string challengeParams)
        {
            if (string.IsNullOrEmpty(challengeParams)) return null;

            var fields = ParseAuthParams(challengeParams);
            if (!fields.TryGetValue("realm", out string realm) ||
                !fields.TryGetValue("nonce", out string nonce))
            {
                return null;
            }

            fields.TryGetValue("qop", out string qop);
            fields.TryGetValue("opaque", out string opaque);

            // Calculate HA1 = MD5(username:realm:password)
            string ha1 = ComputeMd5($"{_username}:{realm}:{_password}");

            // Calculate HA2 = MD5(method:digestURI)
            string ha2 = ComputeMd5($"{httpMethod}:{uri}");

            string cnonce = Guid.NewGuid().ToString("N").Substring(0, 16);
            string nc = (++_nonceCount).ToString("x8");

            string digestResponse;
            bool useQop = !string.IsNullOrEmpty(qop) && qop.Contains("auth");

            if (useQop)
            {
                // response = MD5(HA1:nonce:nc:cnonce:qop:HA2)
                digestResponse = ComputeMd5($"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}");
            }
            else
            {
                // Legacy RFC 2069 fallback: MD5(HA1:nonce:HA2)
                digestResponse = ComputeMd5($"{ha1}:{nonce}:{ha2}");
            }

            var sb = new StringBuilder();
            sb.Append($"username=\"{_username}\", ");
            sb.Append($"realm=\"{realm}\", ");
            sb.Append($"nonce=\"{nonce}\", ");
            sb.Append($"uri=\"{uri}\", ");
            sb.Append($"response=\"{digestResponse}\"");

            if (useQop)
            {
                sb.Append($", qop=auth, nc={nc}, cnonce=\"{cnonce}\"");
            }

            if (!string.IsNullOrEmpty(opaque))
            {
                sb.Append($", opaque=\"{opaque}\"");
            }

            return sb.ToString();
        }

        private Dictionary<string, string> ParseAuthParams(string header)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var matches = Regex.Matches(header, @"(\w+)=""([^""]*)""|(\w+)=([^,\s]+)");

            foreach (Match m in matches)
            {
                if (!string.IsNullOrEmpty(m.Groups[1].Value))
                    dict[m.Groups[1].Value] = m.Groups[2].Value;
                else if (!string.IsNullOrEmpty(m.Groups[3].Value))
                    dict[m.Groups[3].Value] = m.Groups[4].Value;
            }

            return dict;
        }

        private string ComputeMd5(string input)
        {
            using (var md5 = MD5.Create())
            {
                byte[] hashBytes = md5.ComputeHash(Encoding.UTF8.GetBytes(input));
                var sb = new StringBuilder(hashBytes.Length * 2);
                foreach (byte b in hashBytes)
                {
                    sb.Append(b.ToString("x2"));
                }
                return sb.ToString();
            }
        }
    }
}