"""Security policy management and detection rule inspection endpoints."""

import json
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.analyzer import analyzer
from app.core.database import get_db
from app.core.policy_engine import PolicyConfig
from app.core.seed import DEFAULT_CATEGORY_WEIGHTS
from app.models.orm import SecurityPolicy
from app.models.policy import (
    PolicyCreate,
    PolicyResponse,
    PolicyUpdate,
    RuleDescriptor,
)
from app.services.telemetry import resolve_policy


router = APIRouter(tags=["Policies & Rules"])


def _serialize_policy(p: SecurityPolicy) -> PolicyResponse:
    cfg = PolicyConfig.from_orm(p)
    return PolicyResponse(
        id=p.id,
        name=p.name,
        description=p.description,
        is_active=p.is_active,
        block_threshold=cfg.block_threshold,
        flag_threshold=cfg.flag_threshold,
        redact_pii=cfg.redact_pii,
        redact_secrets=cfg.redact_secrets,
        block_on_critical_secret=cfg.block_on_critical_secret,
        enable_obfuscation_penalty=cfg.enable_obfuscation_penalty,
        enable_ml_classifier=cfg.enable_ml_classifier,
        max_prompt_length=cfg.max_prompt_length,
        category_weights=cfg.category_weights,
        custom_block_terms=cfg.custom_block_terms,
        custom_allow_terms=cfg.custom_allow_terms,
        disabled_rules=sorted(cfg.disabled_rules),
        created_at=p.created_at,
        updated_at=p.updated_at,
    )


@router.get("/policies", response_model=List[PolicyResponse])
def list_policies(db: Session = Depends(get_db)) -> List[PolicyResponse]:
    policies = db.scalars(select(SecurityPolicy).order_by(SecurityPolicy.id.asc())).all()
    return [_serialize_policy(p) for p in policies]


@router.post("/policies", response_model=PolicyResponse, status_code=201)
def create_policy(payload: PolicyCreate, db: Session = Depends(get_db)) -> PolicyResponse:
    existing = db.scalar(select(SecurityPolicy).where(SecurityPolicy.name == payload.name))
    if existing:
        raise HTTPException(status_code=409, detail=f"Policy named '{payload.name}' already exists.")

    weights = dict(DEFAULT_CATEGORY_WEIGHTS)
    weights.update(payload.category_weights)

    policy = SecurityPolicy(
        name=payload.name,
        description=payload.description,
        is_active=False,
        block_threshold=payload.block_threshold,
        flag_threshold=payload.flag_threshold,
        redact_pii=payload.redact_pii,
        redact_secrets=payload.redact_secrets,
        block_on_critical_secret=payload.block_on_critical_secret,
        enable_obfuscation_penalty=payload.enable_obfuscation_penalty,
        enable_ml_classifier=payload.enable_ml_classifier,
        max_prompt_length=payload.max_prompt_length,
        category_weights_json=json.dumps(weights),
        custom_block_terms_json=json.dumps(payload.custom_block_terms),
        custom_allow_terms_json=json.dumps(payload.custom_allow_terms),
        disabled_rules_json=json.dumps(payload.disabled_rules),
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return _serialize_policy(policy)


@router.put("/policies/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: int,
    payload: PolicyUpdate,
    db: Session = Depends(get_db),
) -> PolicyResponse:
    policy = db.get(SecurityPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found.")

    new_block = payload.block_threshold if payload.block_threshold is not None else policy.block_threshold
    new_flag = payload.flag_threshold if payload.flag_threshold is not None else policy.flag_threshold
    if new_flag >= new_block:
        raise HTTPException(
            status_code=422,
            detail="flag_threshold must be strictly less than block_threshold.",
        )

    if payload.name is not None:
        conflict = db.scalar(
            select(SecurityPolicy).where(
                SecurityPolicy.name == payload.name,
                SecurityPolicy.id != policy_id,
            )
        )
        if conflict:
            raise HTTPException(status_code=409, detail=f"Policy named '{payload.name}' already exists.")
        policy.name = payload.name

    if payload.description is not None:
        policy.description = payload.description
    policy.block_threshold = new_block
    policy.flag_threshold = new_flag

    if payload.redact_pii is not None:
        policy.redact_pii = payload.redact_pii
    if payload.redact_secrets is not None:
        policy.redact_secrets = payload.redact_secrets
    if payload.block_on_critical_secret is not None:
        policy.block_on_critical_secret = payload.block_on_critical_secret
    if payload.enable_obfuscation_penalty is not None:
        policy.enable_obfuscation_penalty = payload.enable_obfuscation_penalty
    if payload.enable_ml_classifier is not None:
        policy.enable_ml_classifier = payload.enable_ml_classifier
    if payload.max_prompt_length is not None:
        policy.max_prompt_length = payload.max_prompt_length
    if payload.category_weights is not None:
        weights = dict(DEFAULT_CATEGORY_WEIGHTS)
        weights.update(payload.category_weights)
        policy.category_weights_json = json.dumps(weights)
    if payload.custom_block_terms is not None:
        policy.custom_block_terms_json = json.dumps(payload.custom_block_terms)
    if payload.custom_allow_terms is not None:
        policy.custom_allow_terms_json = json.dumps(payload.custom_allow_terms)
    if payload.disabled_rules is not None:
        policy.disabled_rules_json = json.dumps(payload.disabled_rules)

    db.commit()
    db.refresh(policy)
    return _serialize_policy(policy)


@router.post("/policies/{policy_id}/activate", response_model=PolicyResponse)
def activate_policy(policy_id: int, db: Session = Depends(get_db)) -> PolicyResponse:
    policy = db.get(SecurityPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found.")

    db.execute(update(SecurityPolicy).values(is_active=False))
    policy.is_active = True
    db.commit()
    db.refresh(policy)
    return _serialize_policy(policy)


@router.get("/rules", response_model=List[RuleDescriptor])
def list_detection_rules(db: Session = Depends(get_db)) -> List[RuleDescriptor]:
    active = resolve_policy(db)
    return analyzer.list_rules(active.disabled_rules)
