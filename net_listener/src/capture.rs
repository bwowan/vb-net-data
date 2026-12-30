use pcap;
use flume::Sender;
use std::sync;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use common;
use crate::classify::classify;
use crate::counters::Counters;
use mempool::SlotClass;
use tracing::{info, error, warn};

/// Как часто спрашивать у libpcap потери ядра.
const KERNEL_STATS_EVERY: Duration = Duration::from_secs(1);
/// Доля пула в процентах, которую кадры данных занимать не могут.
const CONTROL_RESERVE_PERCENT: usize = 10;

/// Критическая отметка: при стольких занятых слотах кадры данных отбрасываются.
fn data_limit(capacity: usize) -> usize {
    capacity - capacity * CONTROL_RESERVE_PERCENT / 100
}

/// Берёт слот с учётом окраски. Управляющему кадру годится любой свободный.
fn acquire_for(
    pool: &'static (dyn mempool::PoolAcquire<common::NetData> + Sync),
    class: SlotClass,
) -> Option<mempool::PoolSlot<common::NetData>> {
    if class == SlotClass::Data && pool.in_use() >= data_limit(pool.capacity()) {
        return None;
    }
    let mut slot = pool.acquire()?;
    slot.class = class;
    Some(slot)
}

/// Открывает интерфейс в неразборчивом режиме. `None` — причина уже в логе.
fn open_capture(device: &pcap::Device) -> Option<pcap::Capture<pcap::Active>> {
    let device_name = device.name.as_str();

    let cap = match pcap::Capture::from_device(device_name) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to create capture from device {}: {:?}", device_name, e);
            return None;
        }
    };

    info!("CAP: getting device {}; {:?}", device.name, device.desc);

    // immediate_mode выключен: кадры копятся в кольце libpcap.
    // timeout 1 мс — верхняя задержка кадра и шаг, с которым виден shutdown.
    match cap
        .promisc(true)
        .immediate_mode(false)
        .timeout(1)
        .snaplen(65535)
        .buffer_size(16 * 1024 * 1024)
        .open()
    {
        Ok(c) => Some(c),
        Err(e) => {
            error!("Capture device {}: {:?}", device_name, e);
            None
        }
    }
}


/// Добавляет в счётчик то, что ядро потеряло с прошлого вызова. У pcap счётчик `u32` и может обернуться.
fn note_kernel_lost(cap: &mut pcap::Capture<pcap::Active>, last: &mut u32, counters: &Counters) {
    match cap.stats() {
        Ok(stat) => {
            counters.kernel_lost.fetch_add(u64::from(stat.dropped.wrapping_sub(*last)), Ordering::Relaxed);
            *last = stat.dropped;
        }
        Err(e) => warn!("CAP: stats: {e:?}"),
    }
}

/// Захват пакетов. Блокирующий `next_packet`, вызывать с отдельного потока.
///
/// На каждый кадр: номер, окраска по заголовкам, слот из пула, копия байт, отправка парсеру.
/// Захват никого не ждёт: нет слота — кадр отбрасывается и считается.
///
/// - `device` — интерфейс для захвата;
/// - `sender` — канал к парсерам;
/// - `shutdown_flag` — просьба выйти, проверяется между кадрами;
/// - `pool_acquire` — пул слотов;
/// - `counters` — счётчики, которые уходят в статистику IPC.
pub fn run(
    device: pcap::Device,
    sender: Sender<mempool::PoolSlot<common::NetData>>,
    shutdown_flag: sync::Arc<sync::atomic::AtomicBool>,
    pool_acquire: &'static (dyn mempool::PoolAcquire<common::NetData> + Sync),
    counters: sync::Arc<Counters>,
) {
    info!("CAP: enter capture");

    // Копия имени для логов.
    let device_name = device.name.clone();
    // Номер последнего кадра от pcap. Первый кадр получит 1.
    let mut seq: u64 = 0;
    // libpcap отдаёт потери ядра накопленным числом: храним прошлое значение, чтобы брать прирост.
    // `kernel_at` — когда спрашивали в последний раз.
    let mut kernel_last: u32 = 0;
    let mut kernel_at = Instant::now();

    // Причину неудачи уже записал `open_capture`.
    let Some(mut cap) = open_capture(&device) else {
        error!("CAP: failed to open capture on device {}", device.name);
        return;
    };

    // Сколько потерь управляющих уже попало в лог, чтобы не повторять одно и то же.
    // `do_break` — выйти из цикла по своей причине: ошибка pcap или некому отправлять.
    let mut control_reported: u64 = 0;
    let mut do_break = false;
    while !(shutdown_flag.load(Ordering::Relaxed) || do_break) {
        // Раз в секунду: потери ядра и предупреждение, если брони для управляющих не хватило.
        if kernel_at.elapsed() >= KERNEL_STATS_EVERY {
            note_kernel_lost(&mut cap, &mut kernel_last, &counters);
            kernel_at = Instant::now();
            let control_lost = counters.control_lost.load(Ordering::Relaxed);
            if control_lost > control_reported {
                warn!("CAP: control frames dropped: {control_lost}, reserve is not enough");
                control_reported = control_lost;
            }
        }
        // Ждёт кадр не дольше таймаута, заданного в `open_capture`.
        // `packet.data` указывает в буфер libpcap и действителен только до следующего вызова.
        match cap.next_packet() {
            Ok(packet) => {
                // Номер получает и кадр, которому не досталось слота: так потеря видна по пропуску.
                seq += 1;
                counters.captured.store(seq, Ordering::Relaxed);
                // Класс нужен до взятия слота: от него зависит, дадут ли слот.
                let class = classify(packet.data);
                if let Some(mut slot) = acquire_for(pool_acquire, class) {
                    // Заполняем слот: сырые байты и сведения о захвате. Разбирать будет парсер.
                    // Кадр длиннее буфера обрезается, настоящая длина остаётся в `orig_len`.
                    {   let n = packet.data.len().min(mempool::PACKET_BUF_KEEP);
                        // SAFETY: `n` не больше длины кадра и размера `bin`; слот только что взят,
                        // других владельцев у него нет, с буфером libpcap он не пересекается.
                        unsafe { std::ptr::copy_nonoverlapping(packet.data.as_ptr(), slot.bin.cast::<u8>(), n); }
                        slot.cap_len = n;
                        slot.meta = common::CapMeta {
                            seq,
                            ts_us: packet.header.ts.tv_sec as i64 * 1_000_000 + packet.header.ts.tv_usec as i64,
                            orig_len: packet.header.len,
                        };
                    }
                    // Слот переходит парсеру. Если отправить не вышло, он вернётся в пул при `Drop`.
                    match sender.try_send(slot) {
                        Ok(()) => { }
                        // Не случается: канал вмещает весь пул.
                        Err(flume::TrySendError::Full(_slot)) => {
                            counters.capture_lost.fetch_add(1, Ordering::Relaxed);
                        }
                        // Все парсеры завершились.
                        Err(flume::TrySendError::Disconnected(_slot)) => {
                            info!("Receivers dropped, stopping capture loop on device {}", device_name);
                            do_break = true;
                        }
                    }
                } else {
                    // Слот не достался: для данных занято 90% пула, для управляющих — весь пул.
                    counters.capture_lost.fetch_add(1, Ordering::Relaxed);
                    if class == SlotClass::Control {
                        counters.control_lost.fetch_add(1, Ordering::Relaxed);
                    }
                }
                drop(packet);
            }
            // Тишина в сети: идём на новый круг, чтобы увидеть `shutdown_flag`.
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => {
                error!("Capture error on device {}: {:?}", device_name, e);
                do_break = true;
            }
        }
    }

    // Добираем потери ядра за последнюю неполную секунду и подводим итог в лог.
    note_kernel_lost(&mut cap, &mut kernel_last, &counters);
    let stats = counters.snapshot();
    if stats.capture_lost > 0 || stats.kernel_lost > 0 {
        warn!("CAP: dropped {} packets on {device_name} ({} control), kernel dropped {}",
              stats.capture_lost, counters.control_lost.load(Ordering::Relaxed), stats.kernel_lost);
    }
    info!("CAP: leave capture");
}

#[cfg(test)]
mod tests {
    use super::*;
    use mempool::PoolAcquire;

    /// Данные упираются в отметку 90%, управляющие добирают пул до конца.
    #[test]
    fn data_stops_at_the_mark_control_takes_the_rest() {
        let pool: &'static mempool::MemPool<common::NetData, 20> = Box::leak(Box::new(mempool::MemPool::new()));
        assert_eq!(data_limit(1024), 922);
        let mut held = Vec::new();
        while let Some(slot) = acquire_for(pool, SlotClass::Data) {
            held.push(slot);
        }
        assert_eq!(held.len(), 18);
        while let Some(slot) = acquire_for(pool, SlotClass::Control) {
            assert_eq!(slot.class, SlotClass::Control);
            held.push(slot);
        }
        assert_eq!(pool.in_use(), 20);
    }
}
