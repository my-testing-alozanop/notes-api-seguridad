"""Esquemas de entrada/salida (validacion de datos del cliente)."""
from pydantic import BaseModel, ConfigDict, Field


class NoteIn(BaseModel):
    # extra="forbid": rechaza campos no esperados (p. ej. owner_id) -> evita asignacion masiva
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=2000)


class NoteOut(BaseModel):
    id: int
    owner_id: int
    title: str
    content: str
