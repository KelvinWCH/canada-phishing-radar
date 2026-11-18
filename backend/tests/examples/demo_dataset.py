from functools import cache

from phishing_radar.app.wiring import (
    build_demo_candidate_assessor,
    build_demo_registrable_name_finder,
    build_demo_score_combiner,
)
from phishing_radar.assessments.rule_based_candidate_assessor import RuleBasedCandidateAssessor
from phishing_radar.scoring.rule_based_score_combiner import RuleBasedScoreCombiner
from phishing_radar.site.demo_site_data import DemoSiteData, DemoSiteDataBuilder


@cache
def demo_assessor() -> RuleBasedCandidateAssessor:
    """The assessor ``publish-demo`` uses, built on first use."""
    return build_demo_candidate_assessor()


@cache
def demo_score_combiner() -> RuleBasedScoreCombiner:
    """The score combiner ``publish-demo`` uses, built on first use."""
    return build_demo_score_combiner()


def build_demo() -> DemoSiteData:
    """A fresh build of the demo dataset."""
    return DemoSiteDataBuilder(
        demo_assessor(), demo_score_combiner(), build_demo_registrable_name_finder()
    ).build()
