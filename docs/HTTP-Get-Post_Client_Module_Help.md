HTTP/HTTPS GET-POST Client (SIMPL# Wrapper)
    Library: HttpGetPostClient.clz  |  Class: HttpClientGetPost

    Generic HTTP/HTTPS client for 4-Series processors. Supports dynamic GET/POST
    requests, automatic Basic and Digest authentication handshakes, and TLS/HTTPS
    with self-signed certificate bypass for local LAN devices.

    ---------------------------------------------------------------------------
    PARAMETERS
    ---------------------------------------------------------------------------
    IP_Address$
        Target device IP address or hostname (do NOT include "http://" or
        "https://").

    Port
        Target TCP port (1d - 65535d).
        - Port 443: Automatically uses HTTPS/TLS (accepts self-signed certs).
        - All other ports: Uses standard HTTP (default: 80d).

    Username / Password (Optional)
        Leave blank for unauthenticated devices.
        When populated, the module automatically responds to HTTP 401
        challenges using either Basic or Digest Authentication as requested
        by the target server.
        

    ---------------------------------------------------------------------------
    INPUTS
    ---------------------------------------------------------------------------
    Endpoint$
        Relative API path sent on change (when non-empty).
        Prefix the string with the HTTP verb followed by a space:
        - "GET /api/switch/status?switch=1"   -> Sends HTTP GET
        - "POST /api/switch/ctrl?switch=1&action=trigger" -> Sends HTTP POST
        If no verb prefix is provided, the request defaults to POST.
        A leading "/" is added automatically if omitted.

    Body$ (Optional)
        Payload for POST requests (sent as application/x-www-form-urlencoded).
        May be left commented out ("//") or empty for GET requests and POST
        commands that pass all arguments in the query string.

    ---------------------------------------------------------------------------
    OUTPUTS
    ---------------------------------------------------------------------------
    Status_Code
        HTTP status code returned by the server (e.g., 200d = OK,
        401d = Unauthorized, 404d = Not Found, 500d = Client/Network Error or
        Timeout). Requests time out after 5 seconds.

    Rx$
        Raw HTTP response body (HTTP headers are stripped). Line endings and
        spacing from the server (e.g., CRLF \x0D\x0A in JSON) are preserved
        as received for direct matching with Serial I/O symbols.
        Note: Standard SIMPL serial outputs truncate above ~255 bytes.

    ---------------------------------------------------------------------------
    NOTES
    ---------------------------------------------------------------------------
    - Self-signed certificate bypass is scoped strictly to this module's
      HttpClient instance and does not affect global ServicePointManager
      validation elsewhere in the program.
    - Compatible with Crestron 4-Series processors.