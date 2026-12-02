from backend.collector.windows_event_collector import CollectorConfig, WindowsEventCollector

config = CollectorConfig(
    channels=("Security",),   # or ("Security","System","Application")
    records_per_channel=10
)

collector = WindowsEventCollector(config)
events = collector.collect_once()

print(f"Collected {len(events)} events")
print(events[0] if events else "No events")