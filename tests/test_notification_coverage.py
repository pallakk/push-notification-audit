import unittest

from auditor.notification_coverage import (
    summarize_notifications
)


class NotificationCoverageTests(unittest.TestCase):

    def setUp(self):
        self.run = {
            "run_id": "notification_test",
            "package": "com.sfgg.pushtest"
        }

    def event(self, key="key1",
              kind="notification_posted"):
        return {
            **self.run,
            "event": kind,
            "notificationKey": key
        }

    def report(self, events):
        return summarize_notifications(self.run, events)

    def test_same_key_grouped(self):
        r = self.report([
            self.event(),
            self.event()
        ])

        self.assertEqual(r["posted_callbacks"], 2)
        self.assertEqual(
            r["unique_posted_notification_keys"], 1
        )
        self.assertEqual(
            r["repeated_posted_callbacks"], 1
        )

    def test_distinct_keys(self):
        r = self.report([
            self.event("key1"),
            self.event("key2")
        ])

        self.assertEqual(
            r["unique_posted_notification_keys"], 2
        )

    def test_removal_not_counted_as_post(self):
        r = self.report([
            self.event(),
            self.event(kind="notification_removed")
        ])

        self.assertEqual(r["posted_callbacks"], 1)
        self.assertEqual(r["removed_callbacks"], 1)

    def test_removal_only(self):
        r = self.report([
            self.event(kind="notification_removed")
        ])

        self.assertEqual(
            r["unique_posted_notification_keys"], 0
        )

    def test_missing_key(self):
        r = self.report([
            self.event(key=None)
        ])

        self.assertEqual(r["ungrouped_callbacks"], 1)

    def test_foreign_package_ignored(self):
        event = self.event()
        event["package"] = "com.discord"

        r = self.report([event])

        self.assertEqual(r["posted_callbacks"], 0)
        self.assertEqual(r["ignored_records"], 1)

    def test_heartbeat_ignored(self):
        r = self.report([
            self.event(kind="listener_heartbeat")
        ])

        self.assertEqual(r["posted_callbacks"], 0)

    def test_no_false_posting_actor_claim(self):
        r = self.report([self.event()])

        self.assertEqual(
            r["attributed_package"],
            "com.sfgg.pushtest"
        )

        self.assertEqual(
            r["actual_posting_actor"], "unknown"
        )


if __name__ == "__main__":
    unittest.main()
