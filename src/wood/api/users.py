from fastapi import APIRouter

from wood.api.deps import CURRENT_USER_RESPONSES, CurrentUser
from wood.schemas.users import UserRead

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserRead, responses=CURRENT_USER_RESPONSES)
async def read_me(user: CurrentUser):
    return user
