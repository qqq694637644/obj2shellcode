import sys

FNV_PRIME = 0x00000100000001B3
FNV_OFFSET_BASIS = 0xcbf29ce484222325

def fnv1a_64_hash(data: str) -> int:
    """
    Calculates a 64-bit FNV-1a hash for the given string, mimicking the provided C++ function.
    """
    hash_val = FNV_OFFSET_BASIS
    # We encode the Python string into bytes to iterate over it.
    for byte in data.encode('utf-8'):
        hash_val ^= byte
        # In Python, integers have arbitrary precision, so we must manually 
        # handle overflow to match the 64-bit C++ behavior by using a 
        # bitwise AND with 0xFFFFFFFFFFFFFFFF.
        hash_val = (hash_val * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return hash_val

def print_hash(input_string):
    """Calculates and prints the FNV-1a hash of a string."""
    string_hash = fnv1a_64_hash(input_string)
    print(f"'{input_string}' is: {hex(string_hash)} ({string_hash})")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        input_to_hash = sys.argv[1]
        print_hash(input_to_hash)
    else:
        print("Usage: python 计算hash2.py <string_to_hash>")
        # Example to demonstrate functionality
        print("\n--- Examples ---")

        print_hash("360Tray.exe")
        print_hash("360tray.exe")
        print_hash("360Safe.exe")
        print_hash("HipsDaemon.exe")
        print_hash("HipsTray.exe")
        print_hash("HipsMain.exe")

