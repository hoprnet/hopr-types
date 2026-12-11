use std::{
    collections::HashMap,
    sync::{
        Arc, OnceLock, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use opentelemetry::{
    KeyValue,
    metrics::{
        AsyncInstrument, Counter, Gauge, Histogram, MeterProvider as _, ObservableCounter,
        ObservableGauge,
    },
};
use opentelemetry_sdk::metrics::SdkMeterProvider;

/// Error type for metric operations.
#[derive(Debug)]
pub struct MetricError(String);

impl std::fmt::Display for MetricError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MetricError {}

/// Result type for metric operations.
pub type MetricResult<T> = Result<T, MetricError>;

// ---------------------------------------------------------------------------
// Global metric state
// ---------------------------------------------------------------------------

struct GlobalMetricState {
    exporter: opentelemetry_prometheus_text_exporter::PrometheusExporter,
    provider: SdkMeterProvider,
    prefix_providers: RwLock<Vec<PrefixProvider>>,
}

static GLOBAL_STATE: OnceLock<GlobalMetricState> = OnceLock::new();

#[derive(Clone)]
struct PrefixProvider {
    prefix: String,
    provider: SdkMeterProvider,
}

fn global_state() -> &'static GlobalMetricState {
    GLOBAL_STATE.get_or_init(|| {
        let exporter = opentelemetry_prometheus_text_exporter::PrometheusExporter::builder()
            .without_counter_suffixes()
            .without_units()
            .without_target_info()
            .without_scope_info()
            .build();
        let provider = SdkMeterProvider::builder()
            .with_reader(exporter.clone())
            .build();
        GlobalMetricState {
            exporter,
            provider,
            prefix_providers: RwLock::new(Vec::new()),
        }
    })
}

/// Initializes the global metric state with the given exporter and provider.
///
/// This must be called **before** any metric is created if you want all
/// instruments to feed into a custom provider (e.g. one that also has an OTLP reader).
///
/// Returns `false` if the state was already initialized.
pub fn init_with_provider(
    exporter: opentelemetry_prometheus_text_exporter::PrometheusExporter,
    provider: SdkMeterProvider,
) -> bool {
    GLOBAL_STATE
        .set(GlobalMetricState {
            exporter,
            provider,
            prefix_providers: RwLock::new(Vec::new()),
        })
        .is_ok()
}

/// Registers a meter provider for metric names with the given `prefix`.
///
/// The longest matching prefix wins when multiple prefixes match a metric name.
pub fn register_prefix_provider(prefix: &str, provider: SdkMeterProvider) -> bool {
    if prefix.is_empty() {
        return false;
    }

    let Some(state) = GLOBAL_STATE.get() else {
        return false;
    };

    let mut prefix_providers = state
        .prefix_providers
        .write()
        .expect("prefix provider lock must not be poisoned");

    if let Some(existing) = prefix_providers
        .iter_mut()
        .find(|entry| entry.prefix == prefix)
    {
        existing.provider = provider;
        return true;
    }

    prefix_providers.push(PrefixProvider {
        prefix: prefix.to_string(),
        provider,
    });
    prefix_providers.sort_by_key(|b| std::cmp::Reverse(b.prefix.len()));
    true
}

fn meter_for_metric(metric_name: &str) -> opentelemetry::metrics::Meter {
    let state = global_state();

    if let Some(provider) = state
        .prefix_providers
        .read()
        .expect("prefix provider lock must not be poisoned")
        .iter()
        .find(|entry| metric_name.starts_with(&entry.prefix))
        .map(|entry| entry.provider.clone())
    {
        return provider.meter("hopr");
    }

    state.provider.meter("hopr")
}

/// Gathers all metrics in Prometheus text exposition format.
pub fn gather_all_metrics() -> MetricResult<String> {
    let state = global_state();
    let mut buf = Vec::new();
    state
        .exporter
        .export(&mut buf)
        .map_err(|e| MetricError(e.to_string()))?;
    String::from_utf8(buf).map_err(|e| MetricError(e.to_string()))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn labels_to_attributes(keys: &[String], values: &[&str]) -> Vec<KeyValue> {
    debug_assert_eq!(
        keys.len(),
        values.len(),
        "label key count ({}) must match value count ({})",
        keys.len(),
        values.len()
    );
    keys.iter()
        .zip(values.iter())
        .map(|(k, v)| KeyValue::new(k.clone(), v.to_string()))
        .collect()
}

/// Stores an `f64` in an `AtomicU64` via bit reinterpretation.
struct AtomicF64(AtomicU64);
impl AtomicF64 {
    fn new(val: f64) -> Self {
        Self(AtomicU64::new(val.to_bits()))
    }

    fn load(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }

    /// Atomically swaps the value and returns the previous one.
    fn swap(&self, new: f64) -> f64 {
        f64::from_bits(self.0.swap(new.to_bits(), Ordering::Relaxed))
    }

    /// Atomically adds the delta and returns the resulting value.
    ///
    /// Unlike `AtomicU64::fetch_add`, this returns the new value, not the
    /// previous one.
    fn fetch_add(&self, delta: f64) -> f64 {
        loop {
            let current = self.0.load(Ordering::Relaxed);
            let current_f64 = f64::from_bits(current);
            let new_f64 = current_f64 + delta;
            if self
                .0
                .compare_exchange_weak(
                    current,
                    new_f64.to_bits(),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return new_f64;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SimpleCounter
// ---------------------------------------------------------------------------

/// Represents a simple monotonic unsigned integer counter.
pub struct SimpleCounter {
    name: String,
    ctr: Counter<u64>,
    shadow: AtomicU64,
}

impl SimpleCounter {
    /// Creates a new integer counter with given name and description.
    pub fn new(name: &str, description: &str) -> MetricResult<Self> {
        let ctr = meter_for_metric(name)
            .u64_counter(name.to_string())
            .with_description(description.to_string())
            .build();
        Ok(Self {
            name: name.to_string(),
            ctr,
            shadow: AtomicU64::new(0),
        })
    }

    /// Retrieves the value of the counter.
    pub fn get(&self) -> u64 {
        self.shadow.load(Ordering::Relaxed)
    }

    /// Increments the counter by the given number.
    pub fn increment_by(&self, by: u64) {
        self.ctr.add(by, &[]);
        self.shadow.fetch_add(by, Ordering::Relaxed);
    }

    /// Increments the counter by 1.
    pub fn increment(&self) {
        self.increment_by(1);
    }

    /// Returns the name of the counter given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }
}

// ---------------------------------------------------------------------------
// MultiCounter
// ---------------------------------------------------------------------------

/// Represents a vector of named monotonic unsigned integer counters.
pub struct MultiCounter {
    name: String,
    labels: Vec<String>,
    ctr: Counter<u64>,
}

impl MultiCounter {
    /// Creates a new vector of integer counters with given name, description and counter labels.
    pub fn new(name: &str, description: &str, labels: &[&str]) -> MetricResult<Self> {
        if labels.is_empty() {
            return Err(MetricError(
                "at least a single label must be specified".into(),
            ));
        }
        let ctr = meter_for_metric(name)
            .u64_counter(name.to_string())
            .with_description(description.to_string())
            .build();
        Ok(Self {
            name: name.to_string(),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            ctr,
        })
    }

    /// Increments counter with given labels by the given number.
    pub fn increment_by(&self, label_values: &[&str], by: u64) {
        let attrs = labels_to_attributes(&self.labels, label_values);
        self.ctr.add(by, &attrs);
    }

    /// Increments counter with given labels by 1.
    pub fn increment(&self, label_values: &[&str]) {
        self.increment_by(label_values, 1);
    }

    /// Returns the name of the counter vector given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// Returns the labels of the counters given at construction.
    pub fn labels(&self) -> Vec<&str> {
        self.labels.iter().map(String::as_str).collect()
    }
}

// ---------------------------------------------------------------------------
// GaugeSeries
// ---------------------------------------------------------------------------

/// Shadow of one gauge series, with the update tokens that keep the exported
/// sample in step with the shadow value.
struct GaugeSeries {
    value: AtomicF64,
    update: AtomicU64,
    recorded: AtomicU64,
}

impl GaugeSeries {
    fn new() -> Self {
        Self {
            value: AtomicF64::new(0.0),
            update: AtomicU64::new(0),
            recorded: AtomicU64::new(0),
        }
    }

    fn load(&self) -> f64 {
        self.value.load()
    }

    fn add(&self, delta: f64) {
        self.value.fetch_add(delta);
    }

    fn set(&self, value: f64) {
        self.value.swap(value);
    }

    /// Takes the token of the next update.
    fn begin_update(&self) -> u64 {
        self.update.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Records the shadow value when this update is newer than the last record.
    ///
    /// The SDK keeps the last recorded measurement, so an update that already
    /// lost to a newer record must not replace that sample.
    ///
    /// The check and the record are separate steps. A record that loses a race to
    /// a newer update can therefore leave a sample one update old. The next
    /// update repairs it.
    fn record_update(&self, update: u64, gauge: &Gauge<f64>, attrs: &[KeyValue]) {
        if self.recorded.load(Ordering::Relaxed) >= update {
            return;
        }
        gauge.record(self.load(), attrs);
        self.recorded.store(update, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// SimpleGauge
// ---------------------------------------------------------------------------

/// Represents a simple gauge with floating point values.
pub struct SimpleGauge {
    name: String,
    gauge: Gauge<f64>,
    shadow: GaugeSeries,
}

impl SimpleGauge {
    /// Creates a new gauge with given name and description.
    pub fn new(name: &str, description: &str) -> MetricResult<Self> {
        let gauge = meter_for_metric(name)
            .f64_gauge(name.to_string())
            .with_description(description.to_string())
            .build();
        Ok(Self {
            name: name.to_string(),
            gauge,
            shadow: GaugeSeries::new(),
        })
    }

    /// Increments the gauge by the given value.
    pub fn increment(&self, by: f64) {
        self.shadow.add(by);
        let update = self.shadow.begin_update();
        self.shadow.record_update(update, &self.gauge, &[]);
    }

    /// Decrements the gauge by the given value.
    pub fn decrement(&self, by: f64) {
        self.shadow.add(-by);
        let update = self.shadow.begin_update();
        self.shadow.record_update(update, &self.gauge, &[]);
    }

    /// Sets the gauge to the given value.
    pub fn set(&self, value: f64) {
        self.shadow.set(value);
        let update = self.shadow.begin_update();
        self.shadow.record_update(update, &self.gauge, &[]);
    }

    /// Retrieves the value of the gauge.
    pub fn get(&self) -> f64 {
        self.shadow.load()
    }

    /// Returns the name of the gauge given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }
}

// ---------------------------------------------------------------------------
// MultiGauge
// ---------------------------------------------------------------------------

/// Represents a vector of gauges with floating point values.
pub struct MultiGauge {
    name: String,
    labels: Vec<String>,
    gauge: Gauge<f64>,
    shadow: std::sync::RwLock<std::collections::HashMap<Vec<String>, GaugeSeries>>,
}

impl MultiGauge {
    /// Creates a new vector of gauges with given name, description and counter labels.
    pub fn new(name: &str, description: &str, labels: &[&str]) -> MetricResult<Self> {
        if labels.is_empty() {
            return Err(MetricError(
                "at least a single label must be specified".into(),
            ));
        }
        let gauge = meter_for_metric(name)
            .f64_gauge(name.to_string())
            .with_description(description.to_string())
            .build();
        Ok(Self {
            name: name.to_string(),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            gauge,
            shadow: std::sync::RwLock::new(std::collections::HashMap::new()),
        })
    }

    fn shadow_entry(&self, label_values: &[&str]) -> Vec<String> {
        label_values.iter().map(|s| s.to_string()).collect()
    }

    fn ensure_shadow(&self, key: &[String]) {
        {
            let read = self.shadow.read().unwrap();
            if read.contains_key(key) {
                return;
            }
        }
        let mut write = self.shadow.write().unwrap();
        write.entry(key.to_vec()).or_insert_with(GaugeSeries::new);
    }

    /// Increments gauge with given labels by the given number.
    pub fn increment(&self, label_values: &[&str], by: f64) {
        let attrs = labels_to_attributes(&self.labels, label_values);
        let key = self.shadow_entry(label_values);
        self.ensure_shadow(&key);
        let entries = self.shadow.read().unwrap();
        if let Some(series) = entries.get(&key) {
            series.add(by);
            let update = series.begin_update();
            series.record_update(update, &self.gauge, &attrs);
        }
    }

    /// Decrements gauge with given labels by the given number.
    pub fn decrement(&self, label_values: &[&str], by: f64) {
        let attrs = labels_to_attributes(&self.labels, label_values);
        let key = self.shadow_entry(label_values);
        self.ensure_shadow(&key);
        let entries = self.shadow.read().unwrap();
        if let Some(series) = entries.get(&key) {
            series.add(-by);
            let update = series.begin_update();
            series.record_update(update, &self.gauge, &attrs);
        }
    }

    /// Sets gauge with given labels to the given value.
    pub fn set(&self, label_values: &[&str], value: f64) {
        let key = self.shadow_entry(label_values);
        self.ensure_shadow(&key);
        let attrs = labels_to_attributes(&self.labels, label_values);
        let entries = self.shadow.read().unwrap();
        if let Some(series) = entries.get(&key) {
            series.set(value);
            let update = series.begin_update();
            series.record_update(update, &self.gauge, &attrs);
        }
    }

    /// Retrieves the value of the specified gauge.
    pub fn get(&self, label_values: &[&str]) -> Option<f64> {
        let key = self.shadow_entry(label_values);
        let entries = self.shadow.read().unwrap();
        entries.get(&key).map(GaugeSeries::load)
    }

    /// Returns the name of the gauge vector given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// Returns the labels of the counters given at construction.
    pub fn labels(&self) -> Vec<&str> {
        self.labels.iter().map(String::as_str).collect()
    }
}

// ---------------------------------------------------------------------------
// Observable families
// ---------------------------------------------------------------------------

/// Live series of an observable family, keyed by label values.
///
/// Values are atomics so that updating an existing series takes only the read lock: the map is
/// shared by every series of the family, and some families are updated per packet.
type LiveSeries<A> = Arc<RwLock<HashMap<Vec<String>, A>>>;

/// Reports every live series of a family to an observable instrument's callback.
///
/// Holds the map weakly: the SDK offers no way to unregister a callback, so a family that was
/// dropped must stop reporting through its callback on its own.
fn observe_live_series<A, T>(
    keys: &[String],
    series: &Weak<RwLock<HashMap<Vec<String>, A>>>,
    load: fn(&A) -> T,
    observer: &dyn AsyncInstrument<T>,
) {
    let Some(series) = series.upgrade() else {
        return;
    };
    let Ok(series) = series.read() else {
        return;
    };
    for (values, value) in series.iter() {
        let attrs: Vec<KeyValue> = keys
            .iter()
            .zip(values)
            .map(|(k, v)| KeyValue::new(k.clone(), v.clone()))
            .collect();
        observer.observe(load(value), &attrs);
    }
}

/// The series key of `label_values`, or `None` unless there is exactly one value per label.
///
/// A key of the wrong length would be exported under a truncated label set, colliding with other
/// series, and could never be removed by a correctly sized call.
fn label_key(labels: &[String], label_values: &[&str]) -> Option<Vec<String>> {
    (labels.len() == label_values.len())
        .then(|| label_values.iter().map(|s| s.to_string()).collect())
}

/// Applies `f` to the series of `label_values`, creating it with `new` if it is not live.
///
/// Ignores `label_values` that do not have exactly one value per label.
fn update_series<A>(
    labels: &[String],
    series: &RwLock<HashMap<Vec<String>, A>>,
    label_values: &[&str],
    new: fn() -> A,
    f: impl FnOnce(&A),
) {
    let Some(key) = label_key(labels, label_values) else {
        return;
    };
    if let Ok(live) = series.read()
        && let Some(value) = live.get(&key)
    {
        f(value);
        return;
    }
    if let Ok(mut live) = series.write() {
        f(live.entry(key).or_insert_with(new));
    }
}

/// Removes the series of `label_values`, if it is live.
fn remove_series<A>(
    labels: &[String],
    series: &RwLock<HashMap<Vec<String>, A>>,
    label_values: &[&str],
) {
    if let Some(key) = label_key(labels, label_values)
        && let Ok(mut live) = series.write()
    {
        live.remove(&key);
    }
}

/// A vector of gauges whose series can be removed.
///
/// [`MultiGauge`] keeps every series it ever recorded, and the SDK caps an instrument at 2000
/// series: past that, new label values are folded into one `otel.metric.overflow` series. That is
/// fine for labels with a closed set of values and wrong for labels that come and go, such as a
/// session id. This family reports its live series from an observable callback at each collection
/// instead, so a series [removed](Self::remove) is absent from the next export and frees its place
/// under the limit. Its exported series are bounded by how many are live at once.
pub struct ObservableMultiGauge {
    name: String,
    labels: Vec<String>,
    series: LiveSeries<AtomicF64>,
    _gauge: ObservableGauge<f64>,
}

impl ObservableMultiGauge {
    /// Creates a new vector of gauges with given name, description and labels.
    pub fn new(name: &str, description: &str, labels: &[&str]) -> MetricResult<Self> {
        if labels.is_empty() {
            return Err(MetricError(
                "at least a single label must be specified".into(),
            ));
        }
        let labels: Vec<String> = labels.iter().map(|s| s.to_string()).collect();
        let series = LiveSeries::<AtomicF64>::default();
        let gauge = {
            let (keys, series) = (labels.clone(), Arc::downgrade(&series));
            meter_for_metric(name)
                .f64_observable_gauge(name.to_string())
                .with_description(description.to_string())
                .with_callback(move |observer| {
                    observe_live_series(&keys, &series, AtomicF64::load, observer)
                })
                .build()
        };
        Ok(Self {
            name: name.to_string(),
            labels,
            series,
            _gauge: gauge,
        })
    }

    fn update(&self, label_values: &[&str], f: impl FnOnce(&AtomicF64)) {
        let new = || AtomicF64::new(0.0);
        update_series(&self.labels, &self.series, label_values, new, f);
    }

    /// Increments gauge with given labels by the given number, creating its series at 0 if needed.
    pub fn increment(&self, label_values: &[&str], by: f64) {
        self.update(label_values, |v| {
            v.fetch_add(by);
        });
    }

    /// Decrements gauge with given labels by the given number, creating its series at 0 if needed.
    pub fn decrement(&self, label_values: &[&str], by: f64) {
        self.update(label_values, |v| {
            v.fetch_add(-by);
        });
    }

    /// Sets gauge with given labels to the given value.
    ///
    /// Like every update of this family, it ignores `label_values` that do not have exactly one
    /// value per label.
    pub fn set(&self, label_values: &[&str], value: f64) {
        self.update(label_values, |v| {
            v.swap(value);
        });
    }

    /// Retrieves the value of the specified gauge, or `None` when its series is not live.
    pub fn get(&self, label_values: &[&str]) -> Option<f64> {
        let series = self.series.read().ok()?;
        series
            .get(&label_key(&self.labels, label_values)?)
            .map(AtomicF64::load)
    }

    /// Removes the series with the given labels; the next collection no longer exports it.
    pub fn remove(&self, label_values: &[&str]) {
        remove_series(&self.labels, &self.series, label_values);
    }

    /// Returns the name of the gauge vector given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// Returns the labels of the gauges given at construction.
    pub fn labels(&self) -> Vec<&str> {
        self.labels.iter().map(String::as_str).collect()
    }
}

/// A vector of monotonic counters whose series can be removed.
///
/// The counter counterpart of [`ObservableMultiGauge`]; see there for why. A removed series is no
/// longer exported, and incrementing its labels again starts a new series from zero, which a
/// Prometheus `rate()` reads as a counter reset.
pub struct ObservableMultiCounter {
    name: String,
    labels: Vec<String>,
    series: LiveSeries<AtomicU64>,
    _ctr: ObservableCounter<u64>,
}

impl ObservableMultiCounter {
    /// Creates a new vector of counters with given name, description and labels.
    pub fn new(name: &str, description: &str, labels: &[&str]) -> MetricResult<Self> {
        if labels.is_empty() {
            return Err(MetricError(
                "at least a single label must be specified".into(),
            ));
        }
        let labels: Vec<String> = labels.iter().map(|s| s.to_string()).collect();
        let series = LiveSeries::<AtomicU64>::default();
        let ctr = {
            let (keys, series) = (labels.clone(), Arc::downgrade(&series));
            meter_for_metric(name)
                .u64_observable_counter(name.to_string())
                .with_description(description.to_string())
                .with_callback(move |observer| {
                    observe_live_series(&keys, &series, |v| v.load(Ordering::Relaxed), observer)
                })
                .build()
        };
        Ok(Self {
            name: name.to_string(),
            labels,
            series,
            _ctr: ctr,
        })
    }

    /// Increments counter with given labels by the given number.
    ///
    /// Ignores `label_values` that do not have exactly one value per label.
    pub fn increment_by(&self, label_values: &[&str], by: u64) {
        let new = || AtomicU64::new(0);
        update_series(&self.labels, &self.series, label_values, new, |v| {
            v.fetch_add(by, Ordering::Relaxed);
        });
    }

    /// Increments counter with given labels by 1.
    pub fn increment(&self, label_values: &[&str]) {
        self.increment_by(label_values, 1);
    }

    /// Retrieves the value of the specified counter, or `None` when its series is not live.
    pub fn get(&self, label_values: &[&str]) -> Option<u64> {
        let series = self.series.read().ok()?;
        series
            .get(&label_key(&self.labels, label_values)?)
            .map(|v| v.load(Ordering::Relaxed))
    }

    /// Removes the series with the given labels; the next collection no longer exports it.
    pub fn remove(&self, label_values: &[&str]) {
        remove_series(&self.labels, &self.series, label_values);
    }

    /// Returns the name of the counter vector given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// Returns the labels of the counters given at construction.
    pub fn labels(&self) -> Vec<&str> {
        self.labels.iter().map(String::as_str).collect()
    }
}

// ---------------------------------------------------------------------------
// Timer
// ---------------------------------------------------------------------------

/// Macro to start a timer measurement on a histogram.
#[macro_export]
macro_rules! histogram_start_measure {
    // SimpleHistogram case
    ($v:ident) => {
        $v.start_measure()
    };
    // MultiHistogram case
    ($v:ident, $l:expr) => {
        $v.start_measure($l)
    };
}

/// Represents a timer handle.
pub struct SimpleTimer {
    start: std::time::Instant,
    labels: Option<Vec<KeyValue>>,
}

// ---------------------------------------------------------------------------
// SimpleHistogram
// ---------------------------------------------------------------------------

/// Represents a histogram with floating point values.
pub struct SimpleHistogram {
    name: String,
    hh: Histogram<f64>,
}

impl SimpleHistogram {
    /// Creates a new histogram with the given name, description and buckets.
    /// If no buckets are specified, they will be defined automatically.
    /// The +Inf bucket is always added automatically.
    pub fn new(name: &str, description: &str, buckets: Vec<f64>) -> MetricResult<Self> {
        let hh = meter_for_metric(name)
            .f64_histogram(name.to_string())
            .with_description(description.to_string())
            .with_boundaries(buckets)
            .build();
        Ok(Self {
            name: name.to_string(),
            hh,
        })
    }

    /// Records a value observation to the histogram.
    pub fn observe(&self, value: f64) {
        self.hh.record(value, &[]);
    }

    /// Starts a timer.
    pub fn start_measure(&self) -> SimpleTimer {
        SimpleTimer {
            start: std::time::Instant::now(),
            labels: None,
        }
    }

    /// Stops the given timer and records the elapsed duration in seconds to the histogram.
    pub fn record_measure(&self, timer: SimpleTimer) {
        self.hh.record(timer.start.elapsed().as_secs_f64(), &[]);
    }

    /// Stops the given timer and discards the measured duration in seconds and returns it.
    pub fn cancel_measure(&self, timer: SimpleTimer) -> f64 {
        timer.start.elapsed().as_secs_f64()
    }

    /// Returns the name of the histogram given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }
}

// ---------------------------------------------------------------------------
// MultiHistogram
// ---------------------------------------------------------------------------

/// Represents a vector of histograms with floating point values.
pub struct MultiHistogram {
    name: String,
    labels: Vec<String>,
    hh: Histogram<f64>,
}

impl MultiHistogram {
    /// Creates a new histogram with the given name, description, buckets and labels.
    /// If no buckets are specified, they will be defined automatically.
    /// The +Inf bucket is always added automatically.
    pub fn new(
        name: &str,
        description: &str,
        buckets: Vec<f64>,
        labels: &[&str],
    ) -> MetricResult<Self> {
        if labels.is_empty() {
            return Err(MetricError(
                "at least a single label must be specified".into(),
            ));
        }
        let hh = meter_for_metric(name)
            .f64_histogram(name.to_string())
            .with_description(description.to_string())
            .with_boundaries(buckets)
            .build();
        Ok(Self {
            name: name.to_string(),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            hh,
        })
    }

    /// Starts a timer for a histogram with the given labels.
    pub fn start_measure(&self, label_values: &[&str]) -> MetricResult<SimpleTimer> {
        Ok(SimpleTimer {
            start: std::time::Instant::now(),
            labels: Some(labels_to_attributes(&self.labels, label_values)),
        })
    }

    /// Records a value observation to the histogram with the given labels.
    pub fn observe(&self, label_values: &[&str], value: f64) {
        let attrs = labels_to_attributes(&self.labels, label_values);
        self.hh.record(value, &attrs);
    }

    /// Stops the given timer and records the elapsed duration in seconds to the multi-histogram.
    pub fn record_measure(&self, timer: SimpleTimer) {
        let elapsed = timer.start.elapsed().as_secs_f64();
        let attrs = timer.labels.as_deref().unwrap_or(&[]);
        self.hh.record(elapsed, attrs);
    }

    /// Stops the given timer and discards the measured duration in seconds and returns it.
    pub fn cancel_measure(&self, timer: SimpleTimer) -> f64 {
        timer.start.elapsed().as_secs_f64()
    }

    /// Returns the name of the histogram given at construction.
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// Returns the labels of the counters given at construction.
    pub fn labels(&self) -> Vec<&str> {
        self.labels.iter().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;

    use super::*;

    #[test]
    fn observable_families_stop_exporting_a_removed_series() -> anyhow::Result<()> {
        let gauge = ObservableMultiGauge::new("otel_obs_gauge", "test", &["session_id"])?;
        let ctr = ObservableMultiCounter::new("otel_obs_ctr", "test", &["session_id"])?;
        gauge.set(&["a"], 3.5);
        gauge.set(&["b"], 7.0);
        ctr.increment_by(&["a"], 4);
        ctr.increment(&["b"]);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert_eq!(
            3.5,
            exported_value(&metrics, "otel_obs_gauge", &[("session_id", "a")])?
        );
        assert_eq!(
            4.0,
            exported_value(&metrics, "otel_obs_ctr", &[("session_id", "a")])?
        );

        gauge.remove(&["a"]);
        ctr.remove(&["a"]);
        assert_eq!(None, gauge.get(&["a"]));
        assert_eq!(None, ctr.get(&["a"]));

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(exported_value(&metrics, "otel_obs_gauge", &[("session_id", "a")]).is_err());
        assert!(exported_value(&metrics, "otel_obs_ctr", &[("session_id", "a")]).is_err());
        assert_eq!(
            7.0,
            exported_value(&metrics, "otel_obs_gauge", &[("session_id", "b")])?
        );
        assert_eq!(
            1.0,
            exported_value(&metrics, "otel_obs_ctr", &[("session_id", "b")])?
        );
        Ok(())
    }

    #[test]
    fn observable_families_stop_exporting_once_dropped() -> anyhow::Result<()> {
        let gauge = ObservableMultiGauge::new("otel_obs_dropped_gauge", "test", &["session_id"])?;
        let ctr = ObservableMultiCounter::new("otel_obs_dropped_ctr", "test", &["session_id"])?;
        gauge.set(&["a"], 1.0);
        ctr.increment(&["a"]);
        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert_eq!(
            1.0,
            exported_value(&metrics, "otel_obs_dropped_gauge", &[("session_id", "a")])?
        );
        assert_eq!(
            1.0,
            exported_value(&metrics, "otel_obs_dropped_ctr", &[("session_id", "a")])?
        );

        drop(gauge);
        drop(ctr);
        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            exported_value(&metrics, "otel_obs_dropped_gauge", &[("session_id", "a")]).is_err()
        );
        assert!(exported_value(&metrics, "otel_obs_dropped_ctr", &[("session_id", "a")]).is_err());
        Ok(())
    }

    #[test]
    fn observable_families_ignore_label_values_of_the_wrong_length() -> anyhow::Result<()> {
        let gauge = ObservableMultiGauge::new("otel_obs_arity_gauge", "test", &["session_id"])?;
        let ctr = ObservableMultiCounter::new("otel_obs_arity_ctr", "test", &["session_id"])?;
        gauge.set(&["a"], 2.0);
        gauge.set(&["a", "x"], 9.0);
        gauge.increment(&[], 9.0);
        ctr.increment_by(&["a"], 2);
        ctr.increment_by(&["a", "x"], 9);

        assert_eq!(None, gauge.get(&["a", "x"]));
        assert_eq!(None, ctr.get(&["a", "x"]));
        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert_eq!(
            2.0,
            exported_value(&metrics, "otel_obs_arity_gauge", &[("session_id", "a")])?
        );
        assert_eq!(
            2.0,
            exported_value(&metrics, "otel_obs_arity_ctr", &[("session_id", "a")])?
        );
        assert_eq!(
            1,
            metrics
                .lines()
                .filter(|l| l.starts_with("otel_obs_arity_gauge"))
                .count()
        );
        assert_eq!(
            1,
            metrics
                .lines()
                .filter(|l| l.starts_with("otel_obs_arity_ctr"))
                .count()
        );
        Ok(())
    }

    /// More label values over time than the SDK's per-instrument limit of 2000, but few at once:
    /// every one of them must get its own series, and none may land in the overflow bucket.
    #[test]
    fn observable_families_do_not_overflow_when_series_come_and_go() -> anyhow::Result<()> {
        let gauge = ObservableMultiGauge::new("otel_obs_churn", "test", &["session_id"])?;
        for i in 0..2100u32 {
            let id = i.to_string();
            gauge.set(&[&id], f64::from(i));
            let metrics = gather_all_metrics().context("gather_all_metrics")?;
            assert_eq!(
                f64::from(i),
                exported_value(&metrics, "otel_obs_churn", &[("session_id", &id)])?,
                "series {i} must be exported under its own label"
            );
            gauge.remove(&[&id]);
        }
        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            !metrics
                .lines()
                .any(|l| l.starts_with("otel_obs_churn") && l.contains("overflow")),
            "no series may be folded into the overflow bucket"
        );
        Ok(())
    }

    /// Parses the exported value of the sample with the given metric name and label set.
    fn exported_value(
        metrics: &str,
        metric_name: &str,
        labels: &[(&str, &str)],
    ) -> anyhow::Result<f64> {
        let mut prefix = metric_name.to_string();
        if !labels.is_empty() {
            let rendered = labels
                .iter()
                .map(|(key, value)| format!("{key}=\"{value}\""))
                .collect::<Vec<_>>()
                .join(",");
            prefix.push_str(&format!("{{{rendered}}}"));
        }
        prefix.push(' ');

        let line = metrics
            .lines()
            .find(|line| line.starts_with(&prefix))
            .with_context(|| format!("sample {prefix} must be exported"))?;
        line[prefix.len()..]
            .trim()
            .parse::<f64>()
            .context("exported value must parse as f64")
    }

    #[test]
    fn simple_counter() -> anyhow::Result<()> {
        let counter = SimpleCounter::new("otel_my_ctr", "test counter")?;

        assert_eq!("otel_my_ctr", counter.name());

        counter.increment();
        assert_eq!(1, counter.get());

        counter.increment_by(9);
        assert_eq!(10, counter.get());

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            metrics.contains("otel_my_ctr"),
            "Prometheus text must contain counter name"
        );

        Ok(())
    }

    #[test]
    fn multi_counter() -> anyhow::Result<()> {
        let counter = MultiCounter::new("otel_my_mctr", "test multicounter", &["version"])?;

        assert_eq!("otel_my_mctr", counter.name());
        assert!(counter.labels().contains(&"version"));

        counter.increment_by(&["1.90.1"], 10);
        counter.increment_by(&["1.89.20"], 1);
        counter.increment_by(&["1.90.1"], 15);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            metrics.contains("otel_my_mctr"),
            "Prometheus text must contain multi counter name"
        );
        assert!(
            metrics.contains("version=\"1.90.1\""),
            "Prometheus text must contain label value"
        );

        Ok(())
    }

    #[test]
    fn simple_gauge() -> anyhow::Result<()> {
        let gauge = SimpleGauge::new("otel_my_gauge", "test gauge")?;

        assert_eq!("otel_my_gauge", gauge.name());

        gauge.increment(10.0);
        assert_eq!(10.0, gauge.get());

        gauge.decrement(5.1);
        assert!((gauge.get() - 4.9).abs() < f64::EPSILON);

        gauge.set(100.0);
        assert_eq!(100.0, gauge.get());

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            metrics.contains("otel_my_gauge"),
            "Prometheus text must contain gauge name"
        );

        Ok(())
    }

    #[test]
    fn multi_gauge() -> anyhow::Result<()> {
        let gauge = MultiGauge::new("otel_my_mgauge", "test multigauge", &["version"])?;

        assert_eq!("otel_my_mgauge", gauge.name());
        assert!(gauge.labels().contains(&"version"));

        gauge.increment(&["1.90.1"], 10.0);
        gauge.increment(&["1.89.20"], 5.0);
        gauge.increment(&["1.90.1"], 15.0);
        gauge.decrement(&["1.89.20"], 2.0);

        assert_eq!(25.0, gauge.get(&["1.90.1"]).context("should be present")?);
        assert_eq!(3.0, gauge.get(&["1.89.20"]).context("should be present")?);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            metrics.contains("otel_my_mgauge"),
            "Prometheus text must contain multi gauge name"
        );

        Ok(())
    }

    #[test]
    fn gauges_should_export_exact_last_value_when_set_sequence_ends_in_zero() -> anyhow::Result<()>
    {
        let simple = SimpleGauge::new("otel_gauge_exact_simple", "test exact gauge")?;
        for value in [22.33, 649.55, 9.21] {
            simple.set(value);
        }
        simple.set(0.0);

        let multi = MultiGauge::new(
            "otel_gauge_exact_multi",
            "test exact multigauge",
            &["version"],
        )?;
        for value in [729.17, 21.52, 9.93] {
            multi.set(&["1.90.1"], value);
        }
        multi.set(&["1.90.1"], 0.0);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert_eq!(
            0.0,
            exported_value(&metrics, "otel_gauge_exact_simple", &[])?
        );
        assert_eq!(
            0.0,
            exported_value(&metrics, "otel_gauge_exact_multi", &[("version", "1.90.1")])?
        );
        assert!(
            metrics.contains("# TYPE otel_gauge_exact_simple gauge"),
            "Prometheus text must declare the simple gauge type"
        );
        assert!(
            metrics.contains("# TYPE otel_gauge_exact_multi gauge"),
            "Prometheus text must declare the multigauge type"
        );
        Ok(())
    }

    #[test]
    fn gauges_should_export_absolute_value_when_incremented_or_decremented() -> anyhow::Result<()> {
        let simple = SimpleGauge::new("otel_gauge_abs_simple", "test absolute gauge")?;
        simple.increment(0.1);
        simple.increment(0.2);
        simple.decrement(0.1);

        let multi = MultiGauge::new(
            "otel_gauge_abs_multi",
            "test absolute multigauge",
            &["version"],
        )?;
        multi.increment(&["1.90.1"], 0.1);
        multi.increment(&["1.90.1"], 0.2);
        multi.decrement(&["1.90.1"], 0.1);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        let simple_exported = exported_value(&metrics, "otel_gauge_abs_simple", &[])?;
        assert_eq!(simple.get(), simple_exported);
        let multi_exported =
            exported_value(&metrics, "otel_gauge_abs_multi", &[("version", "1.90.1")])?;
        assert_eq!(
            multi.get(&["1.90.1"]).context("must be present")?,
            multi_exported
        );
        Ok(())
    }

    #[test]
    fn gauges_should_export_exact_value_when_updated_concurrently() -> anyhow::Result<()> {
        use std::sync::Arc;

        const THREADS: usize = 8;
        const UPDATES: usize = 250;

        let simple = Arc::new(SimpleGauge::new(
            "otel_gauge_concurrent_simple",
            "test concurrent gauge",
        )?);
        let multi = Arc::new(MultiGauge::new(
            "otel_gauge_concurrent_multi",
            "test concurrent multigauge",
            &["version"],
        )?);

        let handles = (0..THREADS)
            .map(|_| {
                let simple = Arc::clone(&simple);
                let multi = Arc::clone(&multi);
                std::thread::spawn(move || {
                    for _ in 0..UPDATES {
                        simple.increment(1.0);
                        multi.increment(&["1.90.1"], 1.0);
                    }
                })
            })
            .collect::<Vec<_>>();
        for handle in handles {
            handle.join().expect("update thread must not panic");
        }

        let expected = (THREADS * UPDATES) as f64;
        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert_eq!(
            expected,
            exported_value(&metrics, "otel_gauge_concurrent_simple", &[])?
        );
        assert_eq!(
            expected,
            exported_value(
                &metrics,
                "otel_gauge_concurrent_multi",
                &[("version", "1.90.1")]
            )?
        );
        Ok(())
    }

    #[test]
    fn simple_histogram() -> anyhow::Result<()> {
        let histogram = SimpleHistogram::new(
            "otel_my_histogram",
            "test histogram",
            vec![1.0, 2.0, 3.0, 4.0, 5.0],
        )?;

        assert_eq!("otel_my_histogram", histogram.name());

        histogram.observe(2.0);
        histogram.observe(2.0);
        histogram.observe(1.0);
        histogram.observe(5.0);

        let timer = histogram_start_measure!(histogram);
        histogram.cancel_measure(timer);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            metrics.contains("otel_my_histogram"),
            "Prometheus text must contain histogram name"
        );

        Ok(())
    }

    #[test]
    fn multi_histogram() -> anyhow::Result<()> {
        let histogram = MultiHistogram::new(
            "otel_my_mhistogram",
            "test histogram",
            vec![1.0, 2.0, 3.0, 4.0, 5.0],
            &["version"],
        )?;

        assert_eq!("otel_my_mhistogram", histogram.name());
        assert!(histogram.labels().contains(&"version"));

        histogram.observe(&["1.90.0"], 2.0);
        histogram.observe(&["1.90.0"], 2.0);
        histogram.observe(&["1.90.0"], 1.0);
        histogram.observe(&["1.90.0"], 5.0);
        histogram.observe(&["1.89.20"], 10.0);

        let timer = histogram_start_measure!(histogram, &["1.90.0"])?;
        histogram.cancel_measure(timer);

        let metrics = gather_all_metrics().context("gather_all_metrics")?;
        assert!(
            metrics.contains("otel_my_mhistogram"),
            "Prometheus text must contain multi histogram name"
        );

        Ok(())
    }
}
