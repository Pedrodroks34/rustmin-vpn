#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::protocol::framing::FrameParser;

fuzz_target!(|data: &[u8]| {
    let Some((&step, stream)) = data.split_first() else {
        return;
    };
    let mut whole = FrameParser::new();
    let at_once = whole.feed(stream);
    let mut chunked = FrameParser::new();
    let mut collected = Vec::new();
    for chunk in stream.chunks(usize::from(step).max(1)) {
        match chunked.feed(chunk) {
            Ok(frames) => collected.extend(frames.into_iter().map(|f| f.payload)),
            Err(_) => return,
        }
    }
    if let Ok(frames) = at_once {
        let payloads: Vec<_> = frames.into_iter().map(|f| f.payload).collect();
        assert_eq!(payloads, collected, "chunking must not change the frames");
    }
});
