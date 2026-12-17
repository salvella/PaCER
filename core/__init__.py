"""Core compilation, verification, OPA execution, and NL engines for PaCER."""

from .cnl_parser import CNLParseError, CNLRule, parse_cnl_rules, parse_single_rule, rules_semantically_equal
from .ontology import DecisionField, InputField, PolicyOntology, validate_rules_against_ontology
from .opa_runner import OPARunner
from .rego_compiler import RegoCompiler
from .roundtrip import RoundTripVerifier

__all__ = [
    "CNLParseError",
    "CNLRule",
    "DecisionField",
    "InputField",
    "OPARunner",
    "PolicyOntology",
    "RegoCompiler",
    "RoundTripVerifier",
    "parse_cnl_rules",
    "parse_single_rule",
    "rules_semantically_equal",
    "validate_rules_against_ontology",
]
