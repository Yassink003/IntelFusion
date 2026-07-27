from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    message: str
    conversation_id: str | None = None


class ChatSource(BaseModel):
    label: str
    excerpt: str
    title: str | None = None
    doc_type: str | None = None
    score: float | None = None


class ChatResponse(BaseModel):
    answer: str
    sources: list[ChatSource] = Field(default_factory=list)
    confidence: float
    security_flags: list[str] = Field(default_factory=list)
