use std::cell::UnsafeCell;
use std::mem::MaybeUninit;

/// Номер слота в пуле, с единицы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handle(pub usize);

/// Окраска слота: какой кадр в нём лежит. Пул цвет не читает, решение принимает захват.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SlotClass {
    #[default]
    Data,
    Control,
}

/// То, что захват знает о пуле: взять слот и узнать заполненность.
pub trait PoolAcquire<T: Send + Clone> {
    fn acquire(&'static self) -> Option<PoolSlot<T>>;
    /// Сколько слотов в пуле всего.
    fn capacity(&self) -> usize;
    /// Сколько слотов занято. Пока берёт только один поток, после ответа число может лишь уменьшиться.
    fn in_use(&self) -> usize;
}
/// Счётчик ссылок слота: его меняют `Clone` и `Drop` у `PoolSlot`.
pub trait IPoolRefChanger {
    fn add_ref(&self, handle: Handle);
    fn del_ref(&self, handle: Handle);
}

/// Сколько байт сырого кадра хранит слот. Более длинный кадр обрезается до этого размера.
pub const PACKET_BUF_KEEP: usize = 4096;

/// Слот пула: разобранный кадр, сырые байты и сведения о захвате.
/// Копия указывает на те же данные; слот свободен, когда уничтожены все копии.
pub struct PoolSlot<T: Send + Clone> {
    pub handle  : Handle,
    pub body    : *mut T,
    pub bin     : *mut [u8; PACKET_BUF_KEEP],
    pub cap_len : usize,
    pub meta    : common::CapMeta,
    pub class   : SlotClass,
    pool        : &'static dyn IPoolRefChanger,
}

impl<T: Send + Clone> PoolSlot<T> {
    fn new(
        handle: Handle,
        body: *mut T,
        bin: *mut [u8; PACKET_BUF_KEEP],
        pool: &'static dyn IPoolRefChanger,
    ) -> Self {
        Self {
            handle,
            body,
            bin,
            cap_len: 0,
            meta: common::CapMeta::default(),
            class: SlotClass::default(),
            pool,
        }
    }
}


impl<T: Send + Clone> Clone for PoolSlot<T> {
    fn clone(&self) -> Self {
        self.pool.add_ref(self.handle);
        Self {
            handle  : self.handle,
            body    : self.body,
            bin     : self.bin,
            cap_len : self.cap_len,
            meta    : self.meta,
            class   : self.class,
            pool    : self.pool,
        }
    }
}

impl<T: Send + Clone> Drop for PoolSlot<T> {
    fn drop(&mut self) {
        self.pool.del_ref(self.handle);
    }
}

unsafe impl<T: Send + Clone> Send for PoolSlot<T> {}

mod private {
    /// Список свободных слотов и счётчики ссылок.
    pub struct PoolState<const COUNT: usize> {
        pub slots_free_count: usize,
        pub slots_free: [u16; COUNT],
        pub slots_ref_counts: [u8; COUNT],
    }

    impl<const COUNT: usize> PoolState<COUNT> {
        pub fn new() -> Self {
            const { 
                assert!(COUNT > 0 && COUNT < 65535, "COUNT must be between 1 and 65534"); 
            }
            Self {
                slots_free_count: COUNT,
                slots_free: std::array::from_fn(|i| (i as u16) + 1), // [1, 2, 3, ..., COUNT]
                slots_ref_counts: std::array::from_fn(|_| 0),
            }
        }
    }
}


/// `T: Clone` — слот хранит значение на месте; копия, если нужна, делается явно.
/// Пул никогда не вызывает `Drop` у содержимого: новое значение пишется поверх старого.
/// Поэтому `T` не должен владеть кучей или другими ресурсами (`Vec`, `String`), иначе они утекут.
/// `needs_drop::<T>()` для проверки не годится: у `heapless::Vec` внутри `NetData` есть свой `Drop`,
/// хотя кучи он не использует.
pub struct MemPool<T: Send + Clone, const COUNT: usize> {
    state : spin::Mutex<private::PoolState<COUNT>>,
    bodies: Box<[UnsafeCell<MaybeUninit<T>>; COUNT]>,
    bins  : Box<[UnsafeCell<MaybeUninit<[u8; PACKET_BUF_KEEP]>>; COUNT]>,
}


unsafe impl<T: Send + Clone, const COUNT: usize> Send for MemPool<T, COUNT> {}
unsafe impl<T: Send + Clone, const COUNT: usize> Sync for MemPool<T, COUNT> {}

impl<T: Send + Clone, const COUNT: usize> MemPool<T, COUNT> {
    pub fn new() -> Self {
        const { assert!(COUNT > 0 && COUNT < u16::MAX as usize - 1, "COUNT must be greater than 0 and less than u16::MAX - 1"); }
        Self {
            state: spin::Mutex::new(private::PoolState::new()),
            bodies: unsafe { Box::<[UnsafeCell<MaybeUninit<T>>; COUNT]>::new_uninit().assume_init() },
            bins  : unsafe { Box::<[UnsafeCell<MaybeUninit<[u8; PACKET_BUF_KEEP]>>; COUNT]>::new_uninit().assume_init() },
        }
    }
}

impl<T: Send + Clone, const COUNT: usize> PoolAcquire<T> for MemPool<T, COUNT> {
    fn acquire(&'static self) -> Option<PoolSlot<T>> {
        let mut state = self.state.lock();
        if state.slots_free_count == 0 {
            None
        } else {
            state.slots_free_count -= 1;
            let handle = Handle(state.slots_free[state.slots_free_count] as usize);
            let idx: usize = handle.0 as usize - 1;
            state.slots_ref_counts[idx] = 1;
            Some(PoolSlot::new(
                handle,
                self.bodies[idx].get() as *mut T,
                self.bins[idx].get() as *mut [u8; PACKET_BUF_KEEP],
                self,
            ))
        }
    }

    fn capacity(&self) -> usize {
        COUNT
    }

    fn in_use(&self) -> usize {
        COUNT - self.state.lock().slots_free_count
    }
}

impl<T: Send + Clone, const COUNT: usize> IPoolRefChanger for MemPool<T, COUNT> {
    fn add_ref(&self, handle: Handle) {
        if handle.0 > 0 && handle.0 <= COUNT {
            let idx: usize = handle.0 as usize - 1;
            let mut state = self.state.lock();
            match state.slots_ref_counts[idx] {
                0       => unreachable!("add_ref of zero-refcounted handle"),
                u8::MAX => panic!("add_ref overflow"),
                n   => state.slots_ref_counts[idx] = n + 1,
            }
        } else {
            panic!("add_ref of invalid handle: {:?}", handle);
        }
    }

    fn del_ref(&self, handle: Handle) {
        if handle.0 > 0  && handle.0 <= COUNT {
            let idx: usize = handle.0 as usize - 1;
            let mut state = self.state.lock();
            match state.slots_ref_counts[idx] {
                0 => {
                    unreachable!("release of zero-refcounted handle");
                }
                1 => {
                    state.slots_ref_counts[idx] = 0;
                    let free_idx = state.slots_free_count;
                    state.slots_free[free_idx] = handle.0 as u16;
                    state.slots_free_count += 1;
                }
                _ => {
                    state.slots_ref_counts[idx] -= 1;
                }
            }
        } else {
            panic!("release of invalid handle: {:?}", handle);
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Слот занят, пока жива хотя бы одна копия. В пул он возвращается после Drop последней.
    #[test]
    fn slot_released_when_last_copy_drops() {
        let pool: &'static MemPool<u32, 1> = Box::leak(Box::new(MemPool::new()));
        let slot = pool.acquire().expect("empty pool");
        assert!(pool.acquire().is_none(), "only slot is still held");
        let copy = slot.clone();
        drop(slot);
        assert!(pool.acquire().is_none(), "clone still holds the slot");
        drop(copy);
        let again = pool.acquire().expect("last drop returned the slot");
        drop(again);
    }

    /// `in_use` считает занятые слоты, а не копии. Окраска копируется вместе со слотом.
    #[test]
    fn counts_used_slots_and_keeps_class() {
        let pool: &'static MemPool<u32, 4> = Box::leak(Box::new(MemPool::new()));
        assert_eq!((pool.capacity(), pool.in_use()), (4, 0));
        let mut slot = pool.acquire().expect("free slot");
        assert_eq!(slot.class, SlotClass::Data);
        slot.class = SlotClass::Control;
        let copy = slot.clone();
        assert_eq!(copy.class, SlotClass::Control);
        assert_eq!(pool.in_use(), 1);
        drop(slot);
        drop(copy);
        assert_eq!(pool.in_use(), 0);
    }

    /// Пул создаётся с рабочим типом `NetData`, а не только с примитивами.
    #[test]
    fn pool_accepts_net_data() {
        let pool: &'static MemPool<common::NetData, 1> = Box::leak(Box::new(MemPool::new()));
        assert!(pool.acquire().is_some());
    }

    /// У каждого слота свой буфер кадра. В него пишется префикс, длина и `CapMeta` копируются вместе со слотом.
    #[test]
    fn slots_have_distinct_writable_bins() {
        let pool: &'static MemPool<u32, 2> = Box::leak(Box::new(MemPool::new()));
        let mut first = pool.acquire().expect("first slot");
        let second = pool.acquire().expect("second slot");
        assert!(!std::ptr::eq(first.bin, second.bin), "slots share one bin");
        unsafe {
            first.bin.cast::<u8>().write(0xAB);
            second.bin.cast::<u8>().write(0xCD);
        }
        assert_eq!(unsafe { first.bin.cast::<u8>().read() }, 0xAB);
        assert_eq!(unsafe { second.bin.cast::<u8>().read() }, 0xCD);
        first.cap_len = 1;
        first.meta = common::CapMeta { seq: 5, ts_us: 6, orig_len: 100 };
        let copy = first.clone();
        assert_eq!(copy.cap_len, 1);
        assert_eq!(copy.meta, first.meta);
        assert!(std::ptr::eq(copy.bin, first.bin));
        drop(copy);
        drop(first);
        drop(second);
    }
}
