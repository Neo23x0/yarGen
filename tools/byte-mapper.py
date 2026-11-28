#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Byte Mapper
# Binary Signature Generator
#
# Florian Roth
# June 2014 (Python 3 compatibility & binary-mode update)

import os
import sys
import argparse
try:
    from colorama import Fore, Style, init
except ImportError:
    class Fore:
        GREEN = "\033[32m"
        CYAN = "\033[36m"
        YELLOW = "\033[33m"
        RED = "\033[31m"
        MAGENTA = "\033[35m"
        WHITE = "\033[37m"
    class Style:
        DIM = "\033[2m"
        RESET_ALL = "\033[0m"
    def init():
        pass

def getFiles(directory, recursive):
    if recursive:
        for root, _, files in os.walk(directory, followlinks=False):
            for filename in sorted(files):
                yield os.path.join(root, filename)
    else:
        for filename in sorted(os.listdir(directory)):
            fp = os.path.join(directory, filename)
            if os.path.isfile(fp):
                yield fp

def parseDir(directory, recursive, numBytes):
    byte_stats = {}
    fileCount = 0
    for filePath in getFiles(directory, recursive):
        if os.path.isdir(filePath):
            continue
        with open(filePath, "rb") as file:
            fileCount += 1
            header = file.read(int(numBytes))
            for pos, byte_val in enumerate(header, start=1):
                hex_byte = f"{byte_val:02x}"
                if pos not in byte_stats:
                    byte_stats[pos] = {hex_byte: 1}
                else:
                    byte_stats[pos][hex_byte] = byte_stats[pos].get(hex_byte, 0) + 1
    return byte_stats, fileCount

def visiualizeStats(byteStats, fileCount, heatMapMode, byteFiller, bytesPerLine, debug=False):
    bytesPrinted = 0
    for byteStat in sorted(byteStats.keys()):
        if debug:
            print("------------------------")
            print(byteStats[byteStat])
        byteToPrint = ".."
        countOfByte = 0
        highestValue = 0
        for key, val in byteStats[byteStat].items():
            if val > highestValue:
                highestValue = val
                byteToPrint = key
                countOfByte = val
        if heatMapMode:
            printHeatMapValue(byteToPrint, countOfByte, fileCount, byteFiller, debug=debug)
        else:
            if countOfByte >= fileCount:
                sys.stdout.write(f"{byteToPrint}{byteFiller}")
            else:
                sys.stdout.write(f"..{byteFiller}")
        bytesPrinted += 1
        if bytesPrinted >= int(bytesPerLine):
            sys.stdout.write("\n")
            bytesPrinted = 0
    printHeatLegend(int(fileCount))

def printHeatMapValue(byteToPrint, countOfByte, fileCount, byteFiller, debug=False):
    if debug:
        print(f"Count of byte: {countOfByte}")
        print(f"File Count: {fileCount}")
    colors = [Fore.GREEN, Fore.CYAN, Fore.YELLOW, Fore.RED, Fore.MAGENTA, Fore.WHITE]
    diff = fileCount - countOfByte
    if 0 <= diff < len(colors):
        sys.stdout.write(f"{colors[diff]}{byteToPrint}{Fore.WHITE}{byteFiller}")
    else:
        sys.stdout.write(f"{Fore.WHITE}{Style.DIM}..{Fore.WHITE}{Style.RESET_ALL}{byteFiller}")

def printHeatLegend(fileCount):
    print("")
    print(f"{Fore.GREEN}GREEN\tContent of all {fileCount} files{Fore.WHITE}")
    labels = [(1, Fore.CYAN, "CYAN"), (2, Fore.YELLOW, "YELLOW"), (3, Fore.RED, "RED"), (4, Fore.MAGENTA, "MAGENTA"), (5, Fore.WHITE, "WHITE")]
    for offset, color, name in labels:
        if fileCount > offset:
            print(f"{color}{name}\tContent of {fileCount - offset} files{Fore.WHITE}")
    if fileCount > 6:
        print(f"{Fore.WHITE}{Style.DIM}..\tNo identical bytes in more than {fileCount - 6} files{Fore.WHITE}{Style.RESET_ALL}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Yara BSG")
    parser.add_argument("-p", metavar="malware-dir", required=True, help="Path to scan for malware")
    parser.add_argument("-r", action="store_true", default=False, help="Be recursive")
    parser.add_argument("-m", action="store_true", default=False, help="Heat map on byte values")
    parser.add_argument("-f", default=" ", metavar="byte-filler", help="character to fill the gap between the bytes")
    parser.add_argument("-c", default=None, metavar="num-occurances", help="Print only bytes that occur in at least X of the samples")
    parser.add_argument("-b", default=1024, type=int, metavar="bytes", help="Number of bytes to print (default: 1024)")
    parser.add_argument("-l", default=16, type=int, metavar="bytes-per-line", help="Number of bytes to print per line (default: 16)")
    parser.add_argument("-d", action="store_true", default=False, help="Debug Info")
    args = parser.parse_args()
    init()
    byteStats, fileCount = parseDir(args.p, args.r, args.b)
    if args.c is not None and not args.m:
        fileCount = int(args.c)
    visiualizeStats(byteStats, fileCount, args.m, args.f, args.l, debug=args.d)
