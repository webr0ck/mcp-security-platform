from unittest import TestCase

from app.services.studio import is_studio_review


class StudioTimeoutTest(TestCase):
    def test_scoped_timeout(self) -> None:
        args = ["studio-id", "studio-id", "service", "tools/call", "patrol_review"]
        self.assertTrue(is_studio_review(*args))
        for i, other in enumerate(["", "other-id", "none", "tools/list", "different_tool"]):
            with self.subTest(index=i):
                changed = args.copy()
                changed[i] = other
                self.assertFalse(is_studio_review(*changed))
        self.assertFalse(is_studio_review("", "", *args[2:]))
