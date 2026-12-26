//! Ransom Guard 主程序：所有逻辑在 `ransom_guard::app`，这里只做转发

fn main() -> Result<(), Box<dyn std::error::Error>> {
    ransom_guard::app::main_entry()
}
