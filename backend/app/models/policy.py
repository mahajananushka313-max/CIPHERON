"""Schemas for security policies and detection rule inspection."""

from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, Field, model_validator


class PolicyBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    description: str = Field(default="", max_length=255)
    block_threshold: int = Field(default=65, ge=10, le=100)
    flag_threshold: int = Field(default=35, ge=5, le=95)
    redact_pii: bool = True
    redact_secrets: bool = True
    block_on_critical_secret: bool = False
    enable_obfuscation_penalty: bool = True
    enable_ml_classifier: bool = True
    max_prompt_length: int = Field(default=16000, ge=100, le=100000)
    category_weights: Dict[str, float] = Field(default_factory=dict)
    custom_block_terms: List[str] = Field(default_factory=list)
    custom_allow_terms: List[str] = Field(default_factory=list)
    disabled_rules: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_thresholds(self) -> "PolicyBase":
        if self.flag_threshold >= self.block_threshold:
            raise ValueError("flag_threshold must be strictly less than block_threshold")
        return self


class PolicyCreate(PolicyBase):
    pass


class PolicyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=64)
    description: Optional[str] = Field(default=None, max_length=255)
    block_threshold: Optional[int] = Field(default=None, ge=10, le=100)
    flag_threshold: Optional[int] = Field(default=None, ge=5, le=95)
    redact_pii: Optional[bool] = None
    redact_secrets: Optional[bool] = None
    block_on_critical_secret: Optional[bool] = None
    enable_obfuscation_penalty: Optional[bool] = None
    enable_ml_classifier: Optional[bool] = None
    max_prompt_length: Optional[int] = Field(default=None, ge=100, le=100000)
    category_weights: Optional[Dict[str, float]] = None
    custom_block_terms: Optional[List[str]] = None
    custom_allow_terms: Optional[List[str]] = None
    disabled_rules: Optional[List[str]] = None


class PolicyResponse(PolicyBase):
    id: int
    is_active: bool
    created_at: datetime
    updated_at: datetime


class RuleDescriptor(BaseModel):
    rule_id: str
    rule_name: str
    category: str
    severity: str
    weight: float
    description: str
    enabled: bool = True
