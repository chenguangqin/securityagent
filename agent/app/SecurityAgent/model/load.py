import os

from strands.models.bedrock import BedrockModel

DEFAULT_MODEL_ID = "global.anthropic.claude-sonnet-5-5"
MODEL_ID_ENV = "SECURITY_AGENT_MODEL_ID"


def load_model() -> BedrockModel:
    """Get Bedrock model client using IAM credentials.

    The model id defaults to ``DEFAULT_MODEL_ID`` and can be overridden with
    the ``SECURITY_AGENT_MODEL_ID`` environment variable (a Bedrock model id,
    e.g. ``global.anthropic.claude-haiku-5-5``). The effective id is recorded
    per run in the report metadata, so runs against different models stay
    attributable.
    """
    model_id = os.environ.get(MODEL_ID_ENV, "").strip() or DEFAULT_MODEL_ID
    return BedrockModel(model_id=model_id)
