/* Mirrors RAMN's STM32L5_FLASH_INSECURE.ld (UDS reprogramming layout):
   the image lives in the first 248K of a 256K bank, so the C firmware's
   bank-swap update scheme keeps working. 0x08000000 is the active bank. */
MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 248K
  RAM   : ORIGIN = 0x20000000, LENGTH = 256K
}
