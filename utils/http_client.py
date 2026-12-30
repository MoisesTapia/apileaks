"""
APILeaks HTTP Request Engine
Advanced HTTP client with rate limiting, retry logic, and authentication support
"""

import asyncio
import random
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

import click
import httpx

from core import __version__
from core.config import AuthContext, AuthType, RateLimitConfig
from core.logging import get_logger

#: Default User-Agent sent when no custom/rotating UA is configured. Derived
#: from the package version so it never drifts from the release (audit follow-up).
DEFAULT_USER_AGENT = f"APILeaks/{__version__}"


def parse_resolve(value: str) -> tuple[str, str]:
    """Parse a ``--resolve`` value of the form ``host:ip`` into ``(host, ip)``.

    Implements the DNS-override parsing for Requirement 29.4/29.7. The value
    must be a single ``host:ip`` pair: a non-empty host and a non-empty IP
    separated by exactly one colon. Anything else (missing colon, empty host or
    IP, extra colons) is rejected with a descriptive ``ValueError`` naming the
    offending value so the CLI layer can exit before any Endpoint_Discovery
    runs (Requirement 29.7).

    Args:
        value: The raw ``--resolve`` argument.

    Returns:
        A ``(host, ip)`` tuple.

    Raises:
        ValueError: If ``value`` is not a well-formed ``host:ip`` pair.
    """
    if value is None or value.count(":") != 1:
        raise ValueError(f"--resolve must be of the form host:ip (got {value!r})")
    host, ip = value.split(":", 1)
    host = host.strip()
    ip = ip.strip()
    if not host or not ip:
        raise ValueError(f"--resolve must be of the form host:ip (got {value!r})")
    return host, ip


class _ResolveOverrideTransport(httpx.AsyncHTTPTransport):
    """httpx transport that overrides DNS resolution for a single host.

    Mounted for the ``--resolve`` host so that every Discovery_Request for that
    host connects to the supplied IP while the original ``Host`` header and SNI
    are preserved (Requirement 29.4). Requests to other hosts never reach this
    transport because it is mounted under an ``all://<host>`` pattern.
    """

    def __init__(self, resolve_host: str, resolve_ip: str, **kwargs):
        super().__init__(**kwargs)
        self._resolve_host = resolve_host
        self._resolve_ip = resolve_ip

    async def handle_async_request(self, request: httpx.Request):
        if request.url.host == self._resolve_host:
            # Preserve the original Host header so virtual-host routing and TLS
            # SNI continue to target the named host, then rewrite the connection
            # host to the override IP.
            request.headers.setdefault("Host", request.url.host)
            request.url = request.url.copy_with(host=self._resolve_ip)
        return await super().handle_async_request(request)


class UserAgentRotator:
    """
    User Agent rotation manager for WAF evasion

    Supports:
    - Random user agent selection from built-in list
    - Custom user agent string
    - User agent rotation from file list
    - Thread-safe rotation for concurrent requests
    """

    # Built-in user agents for random selection
    RANDOM_USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; SM-G998B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
        "curl/8.4.0",
        "Postman/10.20.0",
    ]

    def __init__(
        self,
        mode: str = "default",
        custom_user_agent: str = None,
        user_agent_list: list[str] = None,
    ):
        """
        Initialize User Agent Rotator

        Args:
            mode: "default", "random", "custom", or "rotate"
            custom_user_agent: Custom user agent string (for "custom" mode)
            user_agent_list: List of user agents for rotation (for "rotate" mode)
        """
        self.mode = mode
        self.custom_user_agent = custom_user_agent
        self.user_agent_list = user_agent_list or []
        self.current_index = 0
        self.lock = threading.Lock()

        self.logger = get_logger(__name__).bind(component="user_agent_rotator")

        if mode == "rotate" and not user_agent_list:
            raise ValueError("user_agent_list is required for rotate mode")

        self.logger.debug(
            "User Agent Rotator initialized",
            mode=mode,
            list_size=len(self.user_agent_list) if user_agent_list else 0,
        )

    def get_user_agent(self) -> str:
        """Get the next user agent based on the configured mode"""
        if self.mode == "custom" and self.custom_user_agent:
            return self.custom_user_agent
        elif self.mode == "random":
            return random.choice(self.RANDOM_USER_AGENTS)
        elif self.mode == "rotate" and self.user_agent_list:
            with self.lock:
                user_agent = self.user_agent_list[self.current_index]
                self.current_index = (self.current_index + 1) % len(self.user_agent_list)
                return user_agent
        else:
            # Default user agent
            return DEFAULT_USER_AGENT


class RequestMethod(str, Enum):
    """HTTP request methods"""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


@dataclass
class Request:
    """HTTP request representation"""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)
    data: str | bytes | dict[str, Any] | None = None
    json: dict[str, Any] | None = None
    timeout: float | None = None
    auth_context: str | None = None


@dataclass
class Response:
    """HTTP response representation"""

    status_code: int
    headers: dict[str, str]
    content: bytes
    text: str
    url: str
    elapsed: float
    request_method: str
    timestamp: datetime = field(default_factory=datetime.now)

    @property
    def is_success(self) -> bool:
        """Check if response indicates success (2xx status)"""
        return 200 <= self.status_code < 300

    @property
    def is_redirect(self) -> bool:
        """Check if response is a redirect (3xx status)"""
        return 300 <= self.status_code < 400

    @property
    def is_client_error(self) -> bool:
        """Check if response is a client error (4xx status)"""
        return 400 <= self.status_code < 500

    @property
    def is_server_error(self) -> bool:
        """Check if response is a server error (5xx status)"""
        return 500 <= self.status_code < 600


@dataclass
class RetryConfig:
    """Retry configuration"""

    max_attempts: int = 3
    backoff_factor: float = 2.0
    max_backoff: float = 60.0
    retry_on_status: list[int] = field(default_factory=lambda: [429, 502, 503, 504])
    retry_on_timeout: bool = True


@dataclass
class PerformanceMetrics:
    """HTTP client performance metrics"""

    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    total_response_time: float = 0.0
    min_response_time: float = float("inf")
    max_response_time: float = 0.0
    rate_limited_requests: int = 0
    retried_requests: int = 0

    @property
    def success_rate(self) -> float:
        """Calculate success rate percentage"""
        if self.total_requests == 0:
            return 0.0
        return (self.successful_requests / self.total_requests) * 100

    @property
    def average_response_time(self) -> float:
        """Calculate average response time"""
        if self.total_requests == 0:
            return 0.0
        return self.total_response_time / self.total_requests


class RateLimiter:
    """
    Adaptive rate limiter with exponential backoff and Retry-After header support

    Features:
    - Configurable requests per second
    - Burst capacity
    - Adaptive throttling based on server responses
    - Retry-After header respect
    - Exponential backoff on rate limiting
    """

    def __init__(self, config: RateLimitConfig):
        self.config = config
        self.logger = get_logger(__name__).bind(component="rate_limiter")

        # Rate limiting state
        self.tokens = float(config.burst_size)
        self.last_update = time.time()
        self.requests_this_second = 0
        self.current_second = int(time.time())

        # Adaptive throttling state
        self.current_rps = float(config.requests_per_second)
        self.consecutive_rate_limits = 0
        self.last_rate_limit_time = 0.0

        # Backoff state
        self.backoff_until = 0.0

        self.logger.info(
            "Rate limiter initialized",
            rps=config.requests_per_second,
            burst_size=config.burst_size,
            adaptive=config.adaptive,
        )

    async def acquire(self) -> None:
        """
        Acquire permission to make a request

        This method implements token bucket algorithm with adaptive throttling
        """
        current_time = time.time()

        # Check if we're in backoff period
        if current_time < self.backoff_until:
            wait_time = self.backoff_until - current_time
            self.logger.debug("Waiting for backoff period", wait_time=wait_time)
            await asyncio.sleep(wait_time)
            current_time = time.time()

        # Update token bucket
        await self._update_tokens(current_time)

        # Wait if no tokens available
        if self.tokens < 1.0:
            wait_time = 1.0 / self.current_rps
            self.logger.debug("Rate limit reached, waiting", wait_time=wait_time)
            await asyncio.sleep(wait_time)
            await self._update_tokens(time.time())

        # Consume token
        self.tokens -= 1.0
        self.requests_this_second += 1

        self.logger.debug(
            "Request permission acquired",
            tokens_remaining=self.tokens,
            current_rps=self.current_rps,
        )

    async def _update_tokens(self, current_time: float) -> None:
        """Update token bucket based on elapsed time"""
        time_passed = current_time - self.last_update
        self.last_update = current_time

        # Add tokens based on configured rate
        tokens_to_add = time_passed * self.current_rps
        self.tokens = min(self.config.burst_size, self.tokens + tokens_to_add)

        # Reset per-second counter if needed
        current_second = int(current_time)
        if current_second != self.current_second:
            self.current_second = current_second
            self.requests_this_second = 0

    async def handle_rate_limit_response(self, response: Response) -> None:
        """
        Handle rate limiting response from server

        Args:
            response: HTTP response that indicates rate limiting
        """
        self.consecutive_rate_limits += 1
        self.last_rate_limit_time = time.time()

        self.logger.warning(
            "Rate limit detected",
            status_code=response.status_code,
            consecutive_limits=self.consecutive_rate_limits,
        )

        # Check for Retry-After header
        retry_after = None
        if self.config.respect_retry_after:
            retry_after_header = response.headers.get("Retry-After") or response.headers.get(
                "retry-after"
            )
            if retry_after_header:
                try:
                    retry_after = float(retry_after_header)
                    self.logger.info("Respecting Retry-After header", retry_after=retry_after)
                except ValueError:
                    # Retry-After might be a date, but we'll ignore that for now
                    pass

        # Calculate backoff time
        if retry_after:
            backoff_time = retry_after
        else:
            # Exponential backoff
            backoff_time = min(
                self.config.backoff_factor ** (self.consecutive_rate_limits - 1),
                60.0,  # Max 60 seconds backoff
            )

        self.backoff_until = time.time() + backoff_time

        # Adaptive throttling - reduce RPS if enabled
        if self.config.adaptive and self.consecutive_rate_limits >= 2:
            old_rps = self.current_rps
            self.current_rps = max(1.0, self.current_rps * 0.5)  # Halve the rate
            self.logger.info(
                "Adaptive throttling activated", old_rps=old_rps, new_rps=self.current_rps
            )

    def reset_rate_limit_state(self) -> None:
        """Reset rate limiting state after successful requests"""
        if self.consecutive_rate_limits > 0:
            self.consecutive_rate_limits = 0

            # Gradually restore original RPS if adaptive
            if self.config.adaptive and self.current_rps < self.config.requests_per_second:
                self.current_rps = min(
                    self.config.requests_per_second,
                    self.current_rps * 1.2,  # Increase by 20%
                )
                self.logger.debug(
                    "Restoring RPS after successful requests", current_rps=self.current_rps
                )


class HTTPRequestEngine:
    """
    Advanced HTTP request engine with rate limiting, retry logic, and authentication

    Features:
    - Async HTTP client with connection pooling
    - Adaptive rate limiting with backoff
    - Configurable retry logic
    - Multiple authentication methods support
    - User agent rotation for WAF evasion
    - Performance metrics tracking
    - Health check capabilities
    """

    def __init__(
        self,
        rate_limiter: RateLimiter,
        retry_config: RetryConfig,
        timeout: float = 30.0,
        verify_ssl: bool = True,
        user_agent_rotator: UserAgentRotator = None,
        status_code_filter: list[int] = None,
        hide_status_codes: list[int] = None,
        proxy: str | None = None,
        default_headers: dict[str, str] = None,
        cert: str | tuple[str, str] | None = None,
        ca_bundle: str | None = None,
        resolve: tuple[str, str] | None = None,
        follow_redirects: bool = False,
    ):
        self.rate_limiter = rate_limiter
        self.retry_config = retry_config
        self.timeout = timeout
        self.proxy = proxy
        # When routing through an intercepting proxy (Burp/Caido/Hetty), the proxy
        # terminates TLS with its own CA, so certificate verification must be
        # disabled for HTTPS targets unless the user explicitly opts back in.
        self.verify_ssl = verify_ssl
        # Transport/TLS options for discovery (Requirement 29):
        #   cert: mTLS client certificate presented on every request — a path
        #     string, or a (cert, key) tuple when a cert:key form is supplied
        #     (29.1).
        #   ca_bundle: custom CA bundle path used to verify target certificates;
        #     overrides the boolean verify_ssl only when supplied (29.2).
        #   resolve: a (host, ip) DNS override applied to every request for the
        #     named host (29.4).
        self.cert = cert
        self.ca_bundle = ca_bundle
        self.resolve = resolve
        self.follow_redirects = follow_redirects
        self.user_agent_rotator = user_agent_rotator or UserAgentRotator()
        self.status_code_filter = status_code_filter  # Allowlist of codes to display
        self.hide_status_codes = hide_status_codes  # Denylist of codes to hide
        # Engine-level headers applied to every request unless overridden per
        # call (e.g. operator-supplied discovery headers and the Cookie string).
        # User-Agent is intentionally excluded by callers so it stays managed by
        # the user_agent_rotator.
        self.default_headers = default_headers or {}

        self.logger = get_logger(__name__).bind(component="http_engine")
        self.metrics = PerformanceMetrics()

        # Authentication contexts
        self.auth_contexts: dict[str, AuthContext] = {}
        self.current_auth_context: AuthContext | None = None

        # HTTP client (will be initialized in async context)
        self.client: httpx.AsyncClient | None = None
        self._client_initialized = False

        self.logger.info(
            "HTTP Request Engine initialized",
            timeout=timeout,
            verify_ssl=verify_ssl,
            proxy=proxy or "none",
            max_retries=retry_config.max_attempts,
            user_agent_mode=self.user_agent_rotator.mode,
            status_code_filter=status_code_filter,
        )

    async def _ensure_client(self) -> None:
        """Ensure HTTP client is initialized"""
        if not self._client_initialized:
            # Disable httpx logging to avoid duplicate request logs
            import logging

            logging.getLogger("httpx").setLevel(logging.WARNING)

            # Connection limits for performance
            limits = httpx.Limits(
                max_keepalive_connections=20, max_connections=100, keepalive_expiry=30.0
            )

            # Timeout configuration
            timeout = httpx.Timeout(connect=10.0, read=self.timeout, write=10.0, pool=5.0)

            client_kwargs = {
                "limits": limits,
                "timeout": timeout,
                "verify": self.verify_ssl,
                "follow_redirects": self.follow_redirects,  # configurable per-instance
                "http2": False,  # Disable HTTP/2 to avoid h2 dependency
            }

            # Custom CA bundle (Requirement 29.2): when a CA path is supplied it
            # overrides the boolean verify so target certificates are verified
            # against the supplied trust store. When absent the boolean
            # verify=self.verify_ssl behavior above is preserved intact.
            if self.ca_bundle:
                client_kwargs["verify"] = self.ca_bundle

            # mTLS client certificate (Requirement 29.1): presented on every
            # request when provided. Accepts a path string or a (cert, key)
            # tuple.
            if self.cert:
                client_kwargs["cert"] = self.cert

            # Route all traffic through an intercepting proxy when configured
            # (Burp Suite, Caido, Hetty, etc.), so requests and responses can be
            # captured/inspected. httpx >= 0.26 uses the singular ``proxy`` kwarg.
            # A socks5://user:pass@host:port URL routes every request through the
            # SOCKS5 proxy with proxy auth (Requirement 29.5) — supported via the
            # httpx[socks] extra.
            if self.proxy:
                client_kwargs["proxy"] = self.proxy
                self.logger.info(
                    "Routing HTTP traffic through proxy",
                    proxy=self.proxy,
                    verify_ssl=self.verify_ssl,
                )

            # DNS override (Requirement 29.4): override resolution for the named
            # host to the supplied IP for every Discovery_Request by mounting a
            # transport for that host. The mounted transport inherits the same
            # verify/cert/proxy so mTLS and custom-CA behavior is preserved for
            # the overridden host; all other hosts use the default transport.
            if self.resolve:
                resolve_host, resolve_ip = self.resolve
                transport_kwargs = {"verify": client_kwargs["verify"]}
                if self.cert:
                    transport_kwargs["cert"] = self.cert
                if self.proxy:
                    transport_kwargs["proxy"] = self.proxy
                client_kwargs["mounts"] = {
                    f"all://{resolve_host}": _ResolveOverrideTransport(
                        resolve_host, resolve_ip, **transport_kwargs
                    )
                }
                self.logger.info("Overriding DNS resolution", host=resolve_host, ip=resolve_ip)

            # client_kwargs is built incrementally above with keys/value types
            # that always correspond to a real, correctly-typed AsyncClient
            # parameter (limits=Limits, timeout=Timeout, verify=bool|str,
            # cert=str|tuple, proxy=str, mounts=dict, follow_redirects=bool,
            # http2=bool). mypy cannot verify a dynamically-built dict against
            # AsyncClient's many mutually-exclusive parameter types; this is
            # safe at runtime by construction (see
            # technical-debt/audit-2026-12-full-module-audit.md (Apéndice A)).
            self.client = httpx.AsyncClient(**client_kwargs)  # type: ignore[arg-type]

            self._client_initialized = True
            self.logger.debug("HTTP client initialized")

    async def request(self, method: str, url: str, **kwargs) -> Response:
        """
        Make a single HTTP request with rate limiting and retry logic

        Args:
            method: HTTP method
            url: Request URL
            **kwargs: Additional request parameters

        Returns:
            Response object

        Raises:
            httpx.RequestError: On request failure after all retries
        """
        await self._ensure_client()

        # Create request object
        request = Request(
            method=method.upper(),
            url=url,
            headers=kwargs.get("headers", {}),
            params=kwargs.get("params", {}),
            data=kwargs.get("data"),
            json=kwargs.get("json"),
            timeout=kwargs.get("timeout"),
            auth_context=kwargs.get("auth_context"),
        )

        # Apply engine-level default headers (operator-supplied discovery headers
        # and the Cookie string) without overriding any per-request header.
        for _name, _value in self.default_headers.items():
            request.headers.setdefault(_name, _value)

        # Apply user agent rotation if not already set
        if "User-Agent" not in request.headers:
            request.headers["User-Agent"] = self.user_agent_rotator.get_user_agent()

        # Apply authentication if specified
        if request.auth_context and request.auth_context in self.auth_contexts:
            self._apply_authentication(request, self.auth_contexts[request.auth_context])
        elif self.current_auth_context:
            self._apply_authentication(request, self.current_auth_context)

        # Execute request with retry logic
        return await self._execute_with_retry(request)

    async def batch_request(self, requests: list[Request]) -> list[Response]:
        """
        Execute multiple requests concurrently with rate limiting

        Args:
            requests: List of Request objects

        Returns:
            List of Response objects in same order as input
        """
        await self._ensure_client()

        self.logger.info("Executing batch requests", count=len(requests))

        # Create semaphore to limit concurrent requests
        semaphore = asyncio.Semaphore(10)  # Max 10 concurrent requests

        async def _execute_single(req: Request) -> Response:
            async with semaphore:
                return await self._execute_with_retry(req)

        # Execute all requests concurrently
        tasks = [_execute_single(req) for req in requests]
        responses = await asyncio.gather(*tasks, return_exceptions=True)

        # Convert exceptions to error responses
        result = []
        for i, response in enumerate(responses):
            # BaseException, not Exception: asyncio.gather(..., return_exceptions=True)
            # can surface CancelledError, which in Python 3.8+ inherits from
            # BaseException rather than Exception. Checking only `Exception` let a
            # raw CancelledError slip into `result` as if it were a Response
            # (see technical-debt/audit-2026-12-full-module-audit.md (Apéndice A)).
            if isinstance(response, BaseException):
                self.logger.error("Batch request failed", request_index=i, error=str(response))
                # Create error response
                error_response = Response(
                    status_code=0,
                    headers={},
                    content=b"",
                    text=str(response),
                    url=requests[i].url,
                    elapsed=0.0,
                    request_method=requests[i].method,
                )
                result.append(error_response)
            else:
                result.append(response)

        return result

    async def _execute_with_retry(self, request: Request) -> Response:
        """Execute request with retry logic"""
        last_exception = None

        for attempt in range(self.retry_config.max_attempts):
            try:
                # Rate limiting
                await self.rate_limiter.acquire()

                # Execute request
                start_time = time.time()

                # Prepare httpx request parameters
                request_kwargs = {
                    "headers": request.headers,
                    "timeout": request.timeout or self.timeout,
                }

                # Only include params when non-empty to avoid httpx
                # re-encoding the URL query string (which can corrupt
                # query parameters already embedded in the URL).
                if request.params:
                    request_kwargs["params"] = request.params

                if request.data is not None:
                    request_kwargs["content"] = request.data
                if request.json is not None:
                    request_kwargs["json"] = request.json

                # Make the request. Same dynamically-built-dict pattern as
                # client_kwargs above (headers=dict[str,str], timeout=float|None,
                # params=dict, content=bytes|str|None, json=Any) — safe at
                # runtime, unprovable to mypy without a TypedDict mirroring
                # httpx's full signature (see technical-debt/audit-2026-12-full-module-audit.md (Apéndice A)).
                httpx_response = await self.client.request(
                    method=request.method,
                    url=request.url,
                    **request_kwargs,  # type: ignore[arg-type]
                )

                elapsed = time.time() - start_time

                # Create response object
                response = Response(
                    status_code=httpx_response.status_code,
                    headers=dict(httpx_response.headers),
                    content=httpx_response.content,
                    text=httpx_response.text,
                    url=str(httpx_response.url),
                    elapsed=elapsed,
                    request_method=request.method,
                )

                # Log colored HTTP request (always shown, regardless of log level)
                self._log_colored_request(
                    request.method,
                    request.url,
                    response.status_code,
                    self.status_code_filter,
                    self.hide_status_codes,
                )

                # Update metrics
                self._update_metrics(response, elapsed)

                # Handle rate limiting response
                if response.status_code == 429:
                    await self.rate_limiter.handle_rate_limit_response(response)
                    self.metrics.rate_limited_requests += 1

                    # Retry if not last attempt
                    if attempt < self.retry_config.max_attempts - 1:
                        self.metrics.retried_requests += 1
                        continue
                else:
                    # Reset rate limit state on successful response
                    self.rate_limiter.reset_rate_limit_state()

                # Check if we should retry based on status code
                if (
                    response.status_code in self.retry_config.retry_on_status
                    and attempt < self.retry_config.max_attempts - 1
                ):
                    backoff_time = self.retry_config.backoff_factor**attempt
                    backoff_time = min(backoff_time, self.retry_config.max_backoff)

                    self.logger.debug(
                        "Retrying request due to status code",
                        status_code=response.status_code,
                        attempt=attempt + 1,
                        backoff_time=backoff_time,
                    )

                    self.metrics.retried_requests += 1
                    await asyncio.sleep(backoff_time)
                    continue

                return response

            except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as e:
                last_exception = e
                self.logger.warning(
                    "Request failed", url=request.url, attempt=attempt + 1, error=str(e)
                )

                # Retry on timeout if configured
                if (
                    self.retry_config.retry_on_timeout
                    and attempt < self.retry_config.max_attempts - 1
                ):
                    backoff_time = self.retry_config.backoff_factor**attempt
                    backoff_time = min(backoff_time, self.retry_config.max_backoff)

                    self.metrics.retried_requests += 1
                    await asyncio.sleep(backoff_time)
                    continue

                # Not retrying (retries disabled or attempts exhausted): record
                # the failure exactly once and return an error response. This is
                # unconditional on purpose — previously it was gated on
                # ``attempt == max_attempts - 1`` with no break/continue, so with
                # retry_on_timeout=False the for-loop kept iterating, re-issuing
                # the request and inflating total/failed metrics on each attempt.
                self.metrics.total_requests += 1
                self.metrics.failed_requests += 1

                error_response = Response(
                    status_code=0,
                    headers={},
                    content=b"",
                    text=str(e),
                    url=request.url,
                    elapsed=0.0,
                    request_method=request.method,
                )

                # Log failed request (always shown, regardless of log level)
                self._log_colored_request(
                    request.method,
                    request.url,
                    0,
                    self.status_code_filter,
                    self.hide_status_codes,
                )

                return error_response

        # This should not be reached, but just in case
        raise last_exception or Exception("Request failed after all retries")

    def _apply_authentication(self, request: Request, auth_context: AuthContext) -> None:
        """Apply authentication to request based on auth context"""
        if auth_context.type == AuthType.BEARER:
            # Skip header when token is empty — avoids "Illegal header value b'Bearer '"
            if auth_context.token:
                request.headers["Authorization"] = f"Bearer {auth_context.token}"

        elif auth_context.type == AuthType.BASIC:
            if auth_context.username and auth_context.password:
                import base64

                credentials = f"{auth_context.username}:{auth_context.password}"
                encoded = base64.b64encode(credentials.encode()).decode()
                request.headers["Authorization"] = f"Basic {encoded}"

        elif auth_context.type == AuthType.API_KEY:
            # API key can be in header or query param
            if "X-API-Key" not in request.headers:
                request.headers["X-API-Key"] = auth_context.token

        elif auth_context.type == AuthType.JWT:
            if auth_context.token:
                request.headers["Authorization"] = f"Bearer {auth_context.token}"

        # Add any additional headers from auth context
        request.headers.update(auth_context.headers)

        self.logger.debug(
            "Authentication applied", auth_type=auth_context.type.value, auth_name=auth_context.name
        )

    def _update_metrics(self, response: Response, elapsed: float) -> None:
        """Update performance metrics"""
        self.metrics.total_requests += 1
        self.metrics.total_response_time += elapsed

        if response.is_success:
            self.metrics.successful_requests += 1
        else:
            self.metrics.failed_requests += 1

        # Update min/max response times
        self.metrics.min_response_time = min(self.metrics.min_response_time, elapsed)
        self.metrics.max_response_time = max(self.metrics.max_response_time, elapsed)

    def _log_colored_request(
        self,
        method: str,
        url: str,
        status_code: int,
        status_code_filter: list[int] = None,
        hide_status_codes: list[int] = None,
    ) -> None:
        """Log HTTP request with colored status indicators"""
        # Allowlist: show only codes in the filter when one is set.
        if status_code_filter and status_code not in status_code_filter:
            return  # Skip this request if it doesn't match the filter

        # Denylist: hide codes the operator asked to suppress (e.g. 4xx/5xx).
        if hide_status_codes and status_code in hide_status_codes:
            return

        # ANSI color codes
        GREEN = "\033[92m"
        YELLOW = "\033[93m"
        GRAY = "\033[90m"
        RED = "\033[91m"
        RESET = "\033[0m"

        # Determine color and symbol based on status code
        if status_code == 0:
            color = RED
            symbol = "[x]"
            status_message = "CONNECTION ERROR"
        elif 200 <= status_code < 300:
            color = GREEN
            symbol = "[+]"
        elif 300 <= status_code < 400:
            color = YELLOW
            symbol = "[-]"
        elif 400 <= status_code < 500:
            color = GRAY
            symbol = "[*]"
        elif 500 <= status_code < 600:
            color = RED
            symbol = "[x]"
        else:
            color = GRAY
            symbol = "[?]"

        # Format the HTTP status message (only if not connection error)
        if status_code != 0:
            status_messages = {
                200: "200 OK",
                201: "201 CREATED",
                204: "204 NO CONTENT",
                301: "301 MOVED PERMANENTLY",
                302: "302 FOUND",
                304: "304 NOT MODIFIED",
                400: "400 BAD REQUEST",
                401: "401 UNAUTHORIZED",
                403: "403 FORBIDDEN",
                404: "404 NOT FOUND",
                405: "405 METHOD NOT ALLOWED",
                429: "429 TOO MANY REQUESTS",
                500: "500 INTERNAL SERVER ERROR",
                502: "502 BAD GATEWAY",
                503: "503 SERVICE UNAVAILABLE",
                504: "504 GATEWAY TIMEOUT",
            }

            status_message = status_messages.get(status_code, f"{status_code}")

        # Write the colored request log directly to stdout (bypassing structlog)
        # via click.echo so it always shows regardless of log level and degrades
        # gracefully when piped (broken-pipe/encoding handled by click).
        if status_code == 0:
            click.echo(f'{color}{symbol} HTTP Request: {method} {url} "{status_message}"{RESET}')
        else:
            click.echo(
                f'{color}{symbol} HTTP Request: {method} {url} "HTTP/1.1 {status_message}"{RESET}'
            )

    def set_auth_context(self, auth: AuthContext) -> None:
        """
        Set current authentication context

        Args:
            auth: Authentication context to use for requests
        """
        self.current_auth_context = auth
        self.logger.info(
            "Authentication context set",
            auth_name=auth.name,
            auth_type=auth.type.value,
            privilege_level=auth.privilege_level,
        )

    def add_auth_context(self, name: str, auth: AuthContext) -> None:
        """
        Add named authentication context

        Args:
            name: Name for the auth context
            auth: Authentication context
        """
        self.auth_contexts[name] = auth
        self.logger.debug("Authentication context added", name=name)

    def get_performance_metrics(self) -> PerformanceMetrics:
        """Get current performance metrics"""
        return self.metrics

    async def health_check(self) -> bool:
        """
        Perform health check by making a simple request

        Returns:
            True if healthy, False otherwise
        """
        try:
            await self._ensure_client()

            # Make a simple HEAD request to a reliable endpoint
            response = await self.request("HEAD", "https://httpbin.org/status/200")
            return response.status_code == 200

        except Exception as e:
            self.logger.error(
                "Health check failed", error=str(e), error_type=type(e).__name__, exc_info=True
            )
            return False

    async def close(self) -> None:
        """Close HTTP client and cleanup resources"""
        if self.client:
            await self.client.aclose()
            self._client_initialized = False
            self.logger.debug("HTTP client closed")

    async def __aenter__(self):
        """Async context manager entry"""
        await self._ensure_client()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        await self.close()
