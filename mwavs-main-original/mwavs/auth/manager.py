"""
Authentication manager for handling login sequences, session management,
and credential rotation for authenticated scanning.
"""

import json
import time
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urljoin, urlparse

from mwavs.core.engine import HTTPEngine
from mwavs.core.request_wrapper import RequestWrapper, HTTPMethod, RequestBuilder
from mwavs.core.response_wrapper import ResponseWrapper
from mwavs.core.logger import get_logger
from mwavs.core.exceptions import RequestException

logger = get_logger("auth.manager")


class AuthScheme(Enum):
    """Supported authentication schemes."""
    FORM = "form"
    BASIC = "basic"
    BEARER_TOKEN = "bearer_token"
    API_KEY = "api_key"
    SESSION = "session"


class AuthStatus(Enum):
    """Authentication status."""
    NOT_ATTEMPTED = "not_attempted"
    IN_PROGRESS = "in_progress"
    SUCCESS = "success"
    FAILED = "failed"
    EXPIRED = "expired"


@dataclass
class AuthCredential:
    """Authentication credential."""
    scheme: AuthScheme
    username: Optional[str] = None
    password: Optional[str] = None
    token: Optional[str] = None
    api_key: Optional[str] = None
    api_key_header: Optional[str] = None
    extra_data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LoginStep:
    """A single step in a login sequence."""
    url: str
    method: HTTPMethod = HTTPMethod.GET
    headers: Dict[str, str] = field(default_factory=dict)
    data: Dict[str, Any] = field(default_factory=dict)
    extract_from_response: Optional[Dict[str, str]] = None  # e.g., {"token": "json.path.to.token"}
    validate_response: Optional[Dict[str, Any]] = None  # e.g., {"status_code": 200, "text_contains": "Welcome"}


@dataclass
class AuthSession:
    """Authenticated session state."""
    credential: AuthCredential
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    token: Optional[str] = None
    expires_at: Optional[float] = None
    status: AuthStatus = AuthStatus.NOT_ATTEMPTED
    login_time: Optional[float] = None
    last_used: Optional[float] = None
    
    def is_expired(self) -> bool:
        """Check if session has expired."""
        if self.expires_at is None:
            return False
        return time.time() >= self.expires_at
    
    def is_valid(self) -> bool:
        """Check if session is valid and not expired."""
        return self.status == AuthStatus.SUCCESS and not self.is_expired()


class AuthManager:
    """Manages authentication for scanning operations."""
    
    def __init__(self, engine: HTTPEngine):
        self.engine = engine
        self._sessions: Dict[str, AuthSession] = {}
        self._login_sequences: Dict[str, List[LoginStep]] = {}
        self._credential_rotation: Dict[str, List[AuthCredential]] = {}
        self._current_credential_index: Dict[str, int] = {}
        
    def add_login_sequence(self, name: str, steps: List[LoginStep]) -> None:
        """Add a login sequence for a target or domain."""
        self._login_sequences[name] = steps
        self._current_credential_index[name] = 0
        
    def add_credential_set(self, name: str, credentials: List[AuthCredential]) -> None:
        """Add a set of credentials for rotation."""
        self._credential_rotation[name] = credentials
        if name not in self._current_credential_index:
            self._current_credential_index[name] = 0
    
    def authenticate(self, target: str, credential_name: str = "default") -> AuthSession:
        """
        Perform authentication for a target.
        
        Args:
            target: Target URL or domain
            credential_name: Name of credential set to use
            
        Returns:
            AuthSession object representing the authentication result
        """
        # Check if we have a valid existing session
        if target in self._sessions:
            session = self._sessions[target]
            if session.is_valid():
                return session
        
        # Get credential set
        credentials = self._credential_rotation.get(credential_name, [])
        if not credentials:
            # Create default credential if none specified
            credentials = [AuthCredential(scheme=AuthScheme.FORM)]
            self._credential_rotation[credential_name] = credentials
        
        # Get current credential index
        idx = self._current_credential_index.get(credential_name, 0)
        if idx >= len(credentials):
            idx = 0
            self._current_credential_index[credential_name] = 0
        
        credential = credentials[idx]
        
        # Get login sequence
        login_steps = self._login_sequences.get(target, [])
        if not login_steps:
            # Try domain-based login
            domain = urlparse(target).netloc
            login_steps = self._login_sequences.get(domain, [])
        
        # Perform authentication
        session = self._perform_login(target, credential, login_steps)
        
        # Store session
        self._sessions[target] = session
        
        # Rotate credential for next use
        self._current_credential_index[credential_name] = (idx + 1) % len(credentials)
        
        return session
    
    def _perform_login(self, target: str, credential: AuthCredential, 
                      login_steps: List[LoginStep]) -> AuthSession:
        """Perform the actual login sequence."""
        session = AuthSession(credential=credential)
        session.status = AuthStatus.IN_PROGRESS
        session.login_time = time.time()
        
        try:
            # Apply base credential headers/cookies
            if credential.token:
                session.headers["Authorization"] = f"Bearer {credential.token}"
            if credential.api_key and credential.api_key_header:
                session.headers[credential.api_key_header] = credential.api_key
            
            # Execute login sequence
            for i, step in enumerate(login_steps):
                self.logger.debug(f"Executing login step {i+1}/{len(login_steps)}: {step.method} {step.url}")
                
                # Prepare request
                url = urljoin(target, step.url) if not step.url.startswith(('http://', 'https://')) else step.url
                headers = {**session.headers, **step.headers}
                data = {**session.data, **step.data} if step.data else None
                
                # Create request
                request = RequestBuilder(url)
                request.method(step.method)
                request.headers(headers)
                
                if data:
                    if step.method in [HTTPMethod.POST, HTTPMethod.PUT, HTTPMethod.PATCH]:
                        request.data(data)
                    else:
                        # For GET requests, add as query params
                        request.params(data)
                
                # Add current session cookies
                if session.cookies:
                    request.cookies(session.cookies)
                
                # Execute request
                response = self.engine.request(request.build())
                
                # Extract data from response if needed
                if step.extract_from_response:
                    for key, json_path in step.extract_from_response.items():
                        extracted_value = self._extract_json_value(response.json, json_path)
                        if extracted_value:
                            if key == "token":
                                session.token = str(extracted_value)
                                session.headers["Authorization"] = f"Bearer {session.token}"
                            elif key == "session_id":
                                session.cookies["session_id"] = str(extracted_value)
                            else:
                                session.extra_data[key] = str(extracted_value)
                
                # Validate response if needed
                if step.validate_response:
                    if not self._validate_response(response, step.validate_response):
                        raise RequestException(f"Login step {i+1} validation failed")
                
                # Update session with response data
                session.cookies.update(response.cookies)
                session.headers.update({k: v for k, v in response.headers.items() 
                                      if k.lower() in ['set-cookie', 'authorization']})
                
                # Small delay between steps
                time.sleep(0.5)
            
            # Validate final authentication state
            if self._validate_authentication(target, session):
                session.status = AuthStatus.SUCCESS
                # Set expiration if credential has expiry info
                if credential.extra_data.get("expires_in"):
                    session.expires_at = time.time() + float(credential.extra_data["expires_in"])
                else:
                    # Default to 1 hour
                    session.expires_at = time.time() + 3600
            else:
                session.status = AuthStatus.FAILED
                
        except Exception as e:
            self.logger.error(f"Authentication failed: {e}")
            session.status = AuthStatus.FAILED
            # Don't raise exception - return failed session so scanning can continue unauthenticated
        
        session.last_used = time.time()
        return session
    
    def _extract_json_value(self, json_data: Any, path: str) -> Any:
        """Extract value from JSON using dot notation path."""
        if not json_data or not path:
            return None
        
        try:
            keys = path.split('.')
            current = json_data
            for key in keys:
                if isinstance(current, dict) and key in current:
                    current = current[key]
                elif isinstance(current, list) and key.isdigit():
                    index = int(key)
                    if 0 <= index < len(current):
                        current = current[index]
                    else:
                        return None
                else:
                    return None
            return current
        except Exception:
            return None
    
    def _validate_response(self, response: ResponseWrapper, validation: Dict[str, Any]) -> bool:
        """Validate response against criteria."""
        # Check status code
        if "status_code" in validation:
            if response.status_code != validation["status_code"]:
                return False
        
        # Check if text contains expected string
        if "text_contains" in validation:
            if validation["text_contains"] not in response.text:
                return False
        
        # Check if text does NOT contain expected string
        if "text_not_contains" in validation:
            if validation["text_not_contains"] in response.text:
                return False
        
        # Check header presence/value
        if "header_contains" in validation:
            header_name, expected_value = validation["header_contains"]
            header_value = response.headers.get(header_name, "")
            if expected_value not in header_value:
                return False
        
        return True
    
    def _validate_authentication(self, target: str, session: AuthSession) -> bool:
        """Validate that authentication was successful."""
        # Simple validation: check if we can access a protected resource
        # In a real implementation, this would be more sophisticated
        try:
            # Try to access the target with our session
            request = RequestBuilder(target)
            request.headers(session.headers)
            request.cookies(session.cookies)
            
            response = self.engine.request(request.build())
            
            # If we get a 200 or similar success, consider it valid
            # In practice, you'd check for specific indicators of successful auth
            return response.status_code < 400
        except Exception:
            return False
    
    def get_session(self, target: str) -> Optional[AuthSession]:
        """Get the authenticated session for a target."""
        return self._sessions.get(target)
    
    def invalidate_session(self, target: str) -> None:
        """Invalidate a session."""
        if target in self._sessions:
            self._sessions[target].status = AuthStatus.FAILED
            self._sessions[target].expires_at = time.time()  # Expire immediately
    
    def cleanup_expired_sessions(self) -> None:
        """Remove expired sessions."""
        expired_targets = [
            target for target, session in self._sessions.items() 
            if session.is_expired()
        ]
        for target in expired_targets:
            del self._sessions[target]


