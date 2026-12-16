from pydantic import BaseModel


class TokenRequest(BaseModel):
    token_id: str
    user_id: str
