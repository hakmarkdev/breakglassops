import tempfile
import unittest
from pathlib import Path

from gateway import mask
from security import (
	INCIDENT_TTL,
	Audit,
	authenticate,
	identities,
	initialize,
	issue,
)


class SecurityTests(unittest.TestCase):
	def setUp(self):
		directory = self.enterContext(tempfile.TemporaryDirectory())
		self.state = Path(directory) / "state"
		initialize(self.state)
		self.config = identities(self.state)

	def test_triage_credential_has_read_only_scope(self):
		token = issue(self.state, "triage", clock=lambda: 1000)
		claims = authenticate(f"Bearer {token}", self.config, 1000)
		self.assertIsNotNone(claims)
		self.assertEqual(claims["scope"], "read-only")
		self.assertEqual(claims["sub"], self.config["triage"])

	def test_oncall_credential_expires_at_five_minutes(self):
		token = issue(
			self.state,
			"oncall",
			incident="INC-042",
			clock=lambda: 1000,
		)
		header = f"Bearer {token}"
		expiry = 1000 + INCIDENT_TTL
		claims = authenticate(header, self.config, expiry - 1)
		self.assertIsNotNone(claims)
		self.assertEqual(claims["scope"], "incident-responder")
		self.assertEqual(claims["incident"], "INC-042")
		self.assertIsNone(authenticate(header, self.config, expiry))

	def test_oncall_issuance_requires_incident_reference(self):
		with self.assertRaises(ValueError):
			issue(self.state, "oncall")

	def test_audit_writer_resumes_existing_chain(self):
		first = Audit(self.state)
		first.record(decision="allowed")
		reopened = Audit(self.state)
		self.assertEqual(reopened.count, 1)
		self.assertEqual(reopened.previous, first.previous)
		reopened.record(decision="blocked")
		verified = Audit(self.state)
		self.assertEqual(verified.count, 2)
		self.assertEqual(verified.previous, reopened.previous)

	def test_mask_preserves_punctuation_around_fixture_addresses(self):
		self.assertEqual(
			mask(
				"Contact customer@example.test from 192.0.2.42 or [2001:db8::1]."
			),
			"Contact [EMAIL_REDACTED] from [IP_REDACTED] or [[IP_REDACTED]].",
		)
