from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from backend.ml.base import BaseDetector
    from backend.ml.feature_extractor import EventFeatureExtractor

logger = logging.getLogger("sentinelai-x.explain")

class ExplainerException(Exception):
    """Raised when an explanation cannot be generated."""
    pass


class ShapExplainer:
    """
    Generates feature-level explanations using SHAP for trained BaseDetectors.
    """

    def __init__(self, model: BaseDetector):
        self.model = model
        self.extractor: EventFeatureExtractor = getattr(model, "extractor", None)
        
        if not self.extractor or not getattr(self.extractor, "is_fitted", False):
            raise ExplainerException("Model must have a fitted EventFeatureExtractor to provide explanations.")
        
        self.clf = getattr(model, "model", None)
        if self.clf is None:
            raise ExplainerException("Underlying scikit-learn model not found.")

        self._explainer = None
        self._is_isolation_forest = False
        self._is_random_forest = False

        self._initialize_explainer()

    def _initialize_explainer(self):
        """Initializes the appropriate SHAP explainer based on model type."""
        try:
            import shap
        except ImportError as exc:
            raise ExplainerException(
                "SHAP explainability dependencies are unavailable."
            ) from exc

        clf_type = type(self.clf).__name__
        
        try:
            if clf_type == "IsolationForest":
                self._is_isolation_forest = True
                self._explainer = shap.TreeExplainer(self.clf)
            elif clf_type == "RandomForestClassifier":
                self._is_random_forest = True
                self._explainer = shap.TreeExplainer(self.clf)
            else:
                raise ExplainerException(f"Unsupported model type for SHAP explanation: {clf_type}")
        except Exception as e:
            raise ExplainerException(f"Failed to initialize SHAP Explainer: {e}")

    def explain_event(self, event: CanonicalEvent) -> Tuple[Dict[str, float], List[Dict[str, Any]]]:
        """
        Explains a single event.
        Returns:
            features_dict: The extracted feature values used for inference.
            contributions: List of dicts with 'feature_name', 'feature_value', 'contribution'.
                           Positive contribution means it pushed towards ANOMALY/THREAT.
        """
        X = self.extractor.transform([event])
        if X.shape[0] == 0:
            raise ExplainerException("Feature extraction resulted in empty matrix.")

        feature_names = self.extractor.feature_names
        feature_values = X[0]
        
        features_dict = {
            name: float(val) for name, val in zip(feature_names, feature_values)
        }

        try:
            shap_values = self._explainer.shap_values(X)
        except Exception as e:
            raise ExplainerException(f"SHAP explanation failed: {e}")

        contributions_list = []
        
        if self._is_isolation_forest:
            # SHAP for IF explains path length. Shorter path -> anomaly.
            # So negative SHAP value means it pushes towards anomaly.
            # We invert it so positive contribution = pushes towards anomaly.
            if isinstance(shap_values, list):
                shap_val = shap_values[0][0]
            else:
                shap_val = shap_values[0]
                
            for i, name in enumerate(feature_names):
                contributions_list.append({
                    "feature_name": name,
                    "feature_value": float(feature_values[i]),
                    "contribution": float(-shap_val[i])
                })
                
        elif self._is_random_forest:
            # SHAP for RF classifier. We want the explanation for the positive class (class 1).
            if isinstance(shap_values, list):
                # Older SHAP versions return list of arrays
                if len(shap_values) > 1:
                    shap_val = shap_values[1][0]
                else:
                    shap_val = shap_values[0][0]
            else:
                # Newer SHAP versions return 3D array (n_samples, n_features, n_classes)
                if len(shap_values.shape) == 3:
                    shap_val = shap_values[0, :, 1]
                else:
                    shap_val = shap_values[0]
                    
            for i, name in enumerate(feature_names):
                contributions_list.append({
                    "feature_name": name,
                    "feature_value": float(feature_values[i]),
                    "contribution": float(shap_val[i])
                })

        return features_dict, contributions_list
