import logging
import secrets
import uvicorn
from altipeak_ai_auth import AuthConfig, AuthBackend, AuthCodeCallbackException, CodeOAuthConfig
from contextlib import asynccontextmanager
from copy import deepcopy
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi import Depends, FastAPI
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from fastapi.params import Query
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from starlette import status
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount

from .serializers import TokenRequest

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

logger = logging.getLogger(__name__)


class AuthServer:

    def __init__(
        self,
        host: str,
        port: int,
        *,
        api_key: str,
        auth_backend: AuthBackend,
        auth_configs: list[AuthConfig],
        cors_allowed_origins: list[str] | None = None,
        cors_allowed_methods: list[str] | None = None,
        cors_allowed_headers: list[str] | None = None,
        tls_ca: str | None = None,
        tls_crt: str | None = None,
        tls_key: str | None = None,
        tls_pas: str | None = None,
    ):
        self.host = host
        self.port = port
        self.api_key = api_key
        self.auth_backend = auth_backend
        self.auth_configs = auth_configs
        self.cors_allowed_origins = cors_allowed_origins or ["*"]
        self.cors_allowed_methods = cors_allowed_methods or ["*"]
        self.cors_allowed_headers = cors_allowed_headers or ["*"]
        self.tls_ca = tls_ca
        self.tls_crt = tls_crt
        self.tls_key = tls_key
        self.tls_pas = tls_pas

        #
        #
        #
        self.web_app = FastAPI()

        #
        # Handlers
        #

        @self.web_app.exception_handler(RequestValidationError)
        async def validation_exception_handler(request: Request, exc: RequestValidationError):
            errors = [
                {str(error["loc"][-1]): error["msg"]}
                for error in exc.errors()
            ]
            return JSONResponse(status_code=400, content={"errors": errors})

        #
        # Middlewares — add_middleware order: first added = innermost (closest to router).
        #

        # Handles CORS preflight and injects response headers.
        self.web_app.add_middleware(
            CORSMiddleware,                                     # type: ignore[arg-type]
            allow_origins=self.cors_allowed_origins,            # type: ignore[arg-type]
            allow_methods=self.cors_allowed_methods,            # type: ignore[arg-type]
            allow_headers=self.cors_allowed_headers,            # type: ignore[arg-type]
            allow_credentials=True,                             # type: ignore[arg-type]
        )

        #
        # Templates
        #

        self.templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

        #
        # Views
        #
        @self.web_app.post("/api/v1/token")
        async def get_token(
            request: Request,
            payload: TokenRequest,
            credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer(auto_error=False))
        ):
            if not credentials or not secrets.compare_digest(credentials.credentials, self.api_key):
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"code": "unauthorized", "message": "Invalid API key"},
                )

            for config in self.auth_configs:
                if config.token_id == payload.token_id:

                    if isinstance(config, CodeOAuthConfig):
                        _config = deepcopy(config)
                        _config.redirect_uri = f"{request.url.scheme}://{request.headers.get('host')}/oauth2/callback"
                    else:
                        _config = config

                    try:
                        token = await self.auth_backend.get_token(user_id=payload.user_id, config=_config)
                        return JSONResponse(
                            content={
                                "code": "access_token",
                                "access_token": token.access_token,
                                "expires_at": token.expires_at.isoformat()
                            }
                        )
                    except AuthCodeCallbackException as e:
                        return JSONResponse(
                            content={
                                "code": "auth_code_callback", "auth_url": e.auth_url
                            }
                        )
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"code": "not_found", "message": "Token ID not found"},
            )

        @self.web_app.get("/oauth2/callback")
        async def oauth2_callback(
            request: Request,
            aid: str = Query(..., description="Auth attempt ID"),
            code: str | None = Query(None, description="Authorization code"),
            state: str | None = Query(None, description="State parameter"),
            error: str | None = Query(None, description="Error code"),
            error_description: str | None = Query(None, description="Error description"),
        ):
            try:
                await self.auth_backend.authcode_token_callback(
                    aid=aid,
                    code=code,
                    state=state,
                    error=error,
                    error_description=error_description,
                )

                return self.templates.TemplateResponse(
                    request=request,
                    name="callback.html",
                    context={
                        "title": "You're signed in",
                        "detail": "You can close this tab and go back to the conversation."
                    },
                    status_code=status.HTTP_200_OK,
                )
            except AuthCodeCallbackException as e:
                return self.templates.TemplateResponse(
                    request=request,
                    name="callback.html",
                    context={
                        "title": "Authorization failed",
                        "detail": str(e)
                    },
                    status_code=status.HTTP_400_BAD_REQUEST,
                )
            except Exception:
                logger.exception("An OAuth callback failed unexpectedly (aid=%s)", aid)
                return self.templates.TemplateResponse(
                    request=request,
                    name="callback.html",
                    context={
                        "title": "Authorization failed",
                        "detail": "Something went wrong completing the sign-in. Please try again."
                    },
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

        #
        # Statics
        #
        # self.web_app.mount("/static", StaticFiles(directory="static"), name="static")

    @asynccontextmanager
    async def lifespan(self, _: Starlette):
        try:
            yield
        finally:
            pass

    def run(self):
        combined_app = Starlette(lifespan=self.lifespan, routes=[
            Mount("/", app=self.web_app),
        ])

        tls_enabled = bool(self.tls_crt and self.tls_key)

        scheme = "https" if tls_enabled else "http"

        logger.info("Starting server on %s://%s:%d", scheme, self.host, self.port)

        if not tls_enabled:
            logger.warning("TLS is disabled — ensure a reverse proxy handles encryption in production")

        uvicorn.run(
            combined_app,
            host=self.host,
            port=self.port,
            ssl_certfile=self.tls_crt,
            ssl_keyfile=self.tls_key,
            ssl_keyfile_password=self.tls_pas,
            ssl_ca_certs=self.tls_ca,
            log_config=None,
        )
