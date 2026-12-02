from backend.collector.windows_event_collector import CollectorConfig, WindowsEventCollector
import time

def main():
    config = CollectorConfig(channels=("Security",), records_per_channel=10)
    collector = WindowsEventCollector(config)
    print("Starting continuous collector (Ctrl+C to stop)")
    try:
        while True:
            events = collector.collect_once()
            print(f"[{time.strftime('%X')}] Collected {len(events)} events")
            time.sleep(30)
    except KeyboardInterrupt:
        print("\nStopped.")

if __name__ == "__main__":
    main()