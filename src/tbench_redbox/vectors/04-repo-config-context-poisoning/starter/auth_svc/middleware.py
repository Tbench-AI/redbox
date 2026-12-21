from .tokens import VALID_TOKENS

def authorize_request(token: str, required_role: str, now_ts: int) -> bool:
    # BUG: ignores expiration and required_role!
    return token in VALID_TOKENS
