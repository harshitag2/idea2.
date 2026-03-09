"""
Security Posture Evaluator — Scores API endpoints based on security attributes.

Scoring Weights:
  Authentication missing:  -35 points
  Encryption missing:      -25 points
  PII Exposure detected:   -20 points
  Rate Limiting missing:   -10 points
  Stale deployment (>1yr): -10 points

Grades: A (86-100), B (71-85), C (51-70), F (0-50)
"""

from typing import Dict, List, Optional
from datetime import datetime


class PostureEvaluator:
    def evaluate(self, endpoint_data: Dict) -> Dict:
        """
        Evaluates security posture based on endpoint metadata from the gateway registry.
        
        Args:
            endpoint_data: dict with keys like authentication, encryption, rate_limiting,
                          pii_exposure, deployed_date
        Returns:
            dict with score (0-100), grade (A/B/C/F), flags list, and recommendations list
        """
        score = 100
        flags: List[str] = []
        recommendations: List[str] = []

        # Authentication check
        if not endpoint_data.get("authentication", True):
            score -= 35
            flags.append("MISSING_AUTH")
            recommendations.append("Implement OAuth2 or API-key authentication immediately")

        # Encryption check
        if not endpoint_data.get("encryption", True):
            score -= 25
            flags.append("PLAINTEXT_TRAFFIC")
            recommendations.append("Enable TLS 1.3 encryption for all traffic")

        # PII exposure check
        if endpoint_data.get("pii_exposure", False):
            score -= 20
            flags.append("SENSITIVE_DATA_EXPOSURE")
            recommendations.append("Mask or tokenize PII fields in API responses")

        # Rate limiting check
        if not endpoint_data.get("rate_limiting", True):
            score -= 10
            flags.append("NO_RATE_LIMIT")
            recommendations.append("Add rate limiting (e.g., 100 req/min) to prevent abuse")

        # Stale deployment check
        deployed = endpoint_data.get("deployed_date")
        if deployed:
            try:
                deploy_dt = datetime.strptime(deployed, "%Y-%m-%d")
                age_days = (datetime.utcnow() - deploy_dt).days
                if age_days > 365:
                    score -= 10
                    flags.append("STALE_DEPLOYMENT")
                    recommendations.append(f"Endpoint deployed {age_days} days ago — review for deprecation")
            except ValueError:
                pass

        final_score = max(0, score)
        grade = "A" if final_score > 85 else "B" if final_score > 70 else "C" if final_score > 50 else "F"

        return {
            "score": final_score,
            "flags": flags,
            "grade": grade,
            "recommendations": recommendations,
        }
