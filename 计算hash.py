import sys

def export_HashEncode(data: str) -> int:
    """
    Calculates a hash for the given string, mimicking the provided C++ function.
    
    In C++, DWORD is a 32-bit unsigned integer. Python integers have arbitrary 
    precision, so we must manually handle overflow to match the C++ behavior 
    by using a bitwise AND with 0xFFFFFFFF.
    """
    hash_val = 0x35
    # The C++ code iterates over bytes of a char array. To replicate this,
    # we encode the Python string into bytes, assuming ASCII encoding.
    for byte in data.encode('ascii'):
        hash_val = (hash_val + byte + (hash_val << 1)) & 0xFFFFFFFF
    return hash_val
def print_hash(process_name):
    process_hash = export_HashEncode(process_name)
    print(f"'{process_name}' is: {hex(process_hash)} ({process_hash})")
if __name__ == "__main__":
    if len(sys.argv) > 1:
        input_string = sys.argv[1]
        calculated_hash = export_HashEncode(input_string)
        print(f"The hash for '{input_string}' is: {hex(calculated_hash)} ({calculated_hash})")
    else:
        print("Usage: python 计算hash.py <string_to_hash>")
        # An example to demonstrate functionality
        print_hash("360tray.exe")
        print_hash("360Safe.exe")
        print_hash("HipsDaemon.exe")
        print_hash("HipsTray.exe")
        print_hash("HipsMain.exe")