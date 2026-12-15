use binray_core::{ByteSource, SourceError};
use wasm_bindgen::{JsCast, JsValue};

/// [`ByteSource`] adapter backed by a JS `read_at(offset, length) -> Uint8Array` callback.
///
/// Designed for Dedicated Web Workers using `File.slice()` + `FileReaderSync`.
pub struct JsCallbackSource {
    total_len: u64,
    read_fn: js_sys::Function,
}

impl JsCallbackSource {
    pub fn new(total_len: u64, read_fn: js_sys::Function) -> Self {
        Self { total_len, read_fn }
    }
}

impl ByteSource for JsCallbackSource {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        if offset >= self.total_len || buf.is_empty() {
            return Ok(0);
        }

        let req_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let js_offset = JsValue::from_f64(offset as f64);
        let js_len = JsValue::from_f64(f64::from(req_len));

        let ret = self
            .read_fn
            .call2(&JsValue::NULL, &js_offset, &js_len)
            .map_err(|err| SourceError::new(format!("JS read_at callback threw: {err:?}")))?;

        let arr = ret
            .dyn_into::<js_sys::Uint8Array>()
            .map_err(|_| SourceError::new("JS read_at callback must return a Uint8Array"))?;

        let available = arr.length() as usize;
        let to_copy = available.min(buf.len());
        if to_copy == 0 {
            return Ok(0);
        }
        if to_copy == available {
            arr.copy_to(&mut buf[..to_copy]);
        } else {
            arr.subarray(0, to_copy as u32).copy_to(&mut buf[..to_copy]);
        }
        Ok(to_copy)
    }
}
