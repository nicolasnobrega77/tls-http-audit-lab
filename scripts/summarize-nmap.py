#!/usr/bin/env python3
"""Converte XML do Nmap em um resumo Markdown pequeno e auditável."""

from __future__ import annotations

import argparse
from pathlib import Path
import xml.etree.ElementTree as ET


def text(value: str | None) -> str:
    return (value or "-").replace("|", "\\|").replace("\n", " ").strip()


def build_summary(xml_path: Path) -> str:
    root = ET.parse(xml_path).getroot()
    scanner = root.attrib.get("scanner", "nmap")
    version = root.attrib.get("version", "desconhecida")
    args = root.attrib.get("args", "")
    lines = [
        "# Resumo da auditoria Nmap",
        "",
        f"- Ferramenta: `{text(scanner)} {text(version)}`",
        f"- Comando registrado pelo Nmap: `{text(args)}`",
        "",
        "## Portas e serviços",
        "",
        "| Endereço | Porta | Estado | Serviço | Produto/versão |",
        "|---|---:|---|---|---|",
    ]

    script_rows: list[tuple[str, str, str]] = []
    port_count = 0
    for host in root.findall("host"):
        address_node = host.find("address")
        address = text(address_node.attrib.get("addr") if address_node is not None else None)
        for port in host.findall("./ports/port"):
            state_node = port.find("state")
            service_node = port.find("service")
            state = text(state_node.attrib.get("state") if state_node is not None else None)
            service = text(service_node.attrib.get("name") if service_node is not None else None)
            product = "-"
            if service_node is not None:
                parts = [service_node.attrib.get("product"), service_node.attrib.get("version")]
                product = text(" ".join(part for part in parts if part))
            port_id = text(port.attrib.get("portid"))
            protocol = text(port.attrib.get("protocol"))
            lines.append(f"| {address} | {port_id}/{protocol} | {state} | {service} | {product} |")
            port_count += 1

            for script in port.findall("script"):
                script_rows.append(
                    (port_id, text(script.attrib.get("id")), text(script.attrib.get("output")))
                )

        for script in host.findall("./hostscript/script"):
            script_rows.append(("host", text(script.attrib.get("id")), text(script.attrib.get("output"))))

    if port_count == 0:
        lines.append("| - | - | Nenhuma porta registrada | - | - |")

    lines.extend(
        [
            "",
            "## Resultados NSE",
            "",
            "| Escopo | Script | Resultado resumido |",
            "|---|---|---|",
        ]
    )
    if script_rows:
        for scope, script_id, output in script_rows:
            shortened = output if len(output) <= 300 else output[:297] + "..."
            lines.append(f"| {scope} | `{script_id}` | {shortened} |")
    else:
        lines.append("| - | - | Nenhum resultado NSE registrado |")

    lines.extend(
        [
            "",
            "> Este resumo organiza evidências; ausência de `VULNERABLE` não prova,",
            "> isoladamente, ausência de vulnerabilidade. Resultados inconclusivos ou",
            "> bloqueados devem ser revisados junto ao XML e à saída normal do Nmap.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("xml", type=Path, help="arquivo XML gerado por nmap -oX/-oA")
    parser.add_argument("--output", type=Path, help="arquivo Markdown de saída")
    args = parser.parse_args()
    summary = build_summary(args.xml)
    if args.output:
        args.output.write_text(summary, encoding="utf-8")
    else:
        print(summary, end="")


if __name__ == "__main__":
    main()

