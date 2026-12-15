import logging
from typing import Optional

from backend.app.database import get_event_by_id
from backend.app.models import ExplainRequest, ExplainResponse, FeatureContribution
from backend.ml.service import default_detection_service
from backend.ml.explain.explainer import ExplainerException, ShapExplainer
from backend.ml.lazy import LazyService

logger = logging.getLogger("sentinelai-x.explain")

class ExplainService:
    """
    High-level service orchestrating feature-level explainability for ML predictions.
    """

    def __init__(self, detection_service=default_detection_service):
        self.detection_service = detection_service
        self._explainers = {}

    def _get_explainer(self, model_name: str) -> ShapExplainer:
        if model_name not in self._explainers:
            model = self.detection_service.get_model(model_name)
            if not model.is_fitted:
                raise ExplainerException(f"Model '{model_name}' is not fitted.")
            self._explainers[model_name] = ShapExplainer(model)
        return self._explainers[model_name]

    def explain(
        self, 
        request: ExplainRequest, 
        db_path: Optional[str] = None
    ) -> ExplainResponse:
        """
        Retrieves the event, runs the model prediction, and generates a SHAP explanation.
        """
        event = get_event_by_id(request.event_id, db_path=db_path)
        if not event:
            return ExplainResponse(
                status="error",
                message=f"Event '{request.event_id}' not found.",
                event_id=request.event_id,
                model_name=request.model_name or "unknown",
                prediction="UNKNOWN",
                prediction_score=0.0
            )

        try:
            model_name = request.model_name or self.detection_service._default_model_name
            model = self.detection_service.get_model(model_name)
            
            # 1. Get the actual prediction
            results = model.predict([event])
            if not results:
                raise ExplainerException("Model returned no prediction.")
            
            result = results[0]
            prediction = result.classification
            score = result.anomaly_score
            
            # 2. Get the explanation
            explainer = self._get_explainer(model.name)
            features_dict, contributions_list = explainer.explain_event(event)
            
            # Sort by absolute contribution (highest impact first, positive or negative)
            contributions_list.sort(key=lambda x: abs(x["contribution"]), reverse=True)
            
            feature_contributions = [
                FeatureContribution(**c) for c in contributions_list
            ]
            
            # Separate into positive (towards anomaly) and negative (towards normal)
            top_pos = [c for c in feature_contributions if c.contribution > 0][:5]
            top_neg = [c for c in feature_contributions if c.contribution < 0][:5]
            
            # Generate summary
            if top_pos:
                factors = [f"{c.feature_name}" for c in top_pos[:3]]
                summary = f"The strongest contributing factors driving the {prediction} classification were {', '.join(factors)}."
            else:
                summary = f"No strong positive factors were found driving the {prediction} classification."

            return ExplainResponse(
                status="success",
                event_id=event.event_id,
                model_name=model.name,
                prediction=prediction,
                prediction_score=score,
                features=features_dict,
                feature_contributions=feature_contributions,
                top_positive_factors=top_pos,
                top_negative_factors=top_neg,
                explanation_summary=summary
            )

        except ExplainerException as e:
            logger.warning(f"Explain failed for {request.event_id}: {e}")
            return ExplainResponse(
                status="error",
                message=str(e),
                event_id=request.event_id,
                model_name=request.model_name or "unknown",
                prediction="ERROR",
                prediction_score=0.0
            )
        except KeyError as e:
            logger.warning(f"Explain failed (model not found): {e}")
            return ExplainResponse(
                status="error",
                message=str(e),
                event_id=request.event_id,
                model_name=request.model_name or "unknown",
                prediction="ERROR",
                prediction_score=0.0
            )
        except ValueError as e:
            logger.warning(f"Explain failed (value error): {e}")
            return ExplainResponse(
                status="error",
                message=str(e),
                event_id=request.event_id,
                model_name=request.model_name or "unknown",
                prediction="ERROR",
                prediction_score=0.0
            )
        except RuntimeError as e:
            logger.warning(f"Explain failed (runtime error): {e}")
            return ExplainResponse(
                status="error",
                message=str(e),
                event_id=request.event_id,
                model_name=request.model_name or "unknown",
                prediction="ERROR",
                prediction_score=0.0
            )
        except Exception as e:
            logger.error(f"Unexpected error in explain for {request.event_id}: {e}")
            return ExplainResponse(
                status="error",
                message="Internal explanation error.",
                event_id=request.event_id,
                model_name=request.model_name or "unknown",
                prediction="ERROR",
                prediction_score=0.0
            )

default_explain_service = LazyService(
    ExplainService,
    "ExplainService",
)
