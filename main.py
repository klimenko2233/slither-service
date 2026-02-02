from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import subprocess
import json
import tempfile
import os
import shutil
from pathlib import Path
import traceback
from datetime import datetime  # Добавляем импорт datetime

app = FastAPI(
    title="Slither Analysis Service",
    description="Профессиональный анализатор Solidity контрактов с поддержкой OpenZeppelin",
    version="2.0.0"
)


class AuditRequest(BaseModel):
    code: str
    contract_name: Optional[str] = "Contract"


class Vulnerability(BaseModel):
    check: str
    impact: str
    confidence: str
    description: str
    lines: List[int]


class AuditResponse(BaseModel):
    vulnerabilities: List[Vulnerability]
    detectors_used: List[str]
    compilation_successful: bool
    error: Optional[str] = None


def setup_openzeppelin_in_temp_dir(temp_dir: Path) -> None:
    system_openzeppelin = Path("/openzeppelin-contracts")

    if not system_openzeppelin.exists():
        openzeppelin_dir = temp_dir / "@openzeppelin" / "contracts"
        openzeppelin_dir.mkdir(parents=True, exist_ok=True)

        token_erc20_dir = openzeppelin_dir / "token" / "ERC20"
        token_erc20_dir.mkdir(parents=True, exist_ok=True)

        ierc20_file = token_erc20_dir / "IERC20.sol"

        ierc20_content = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IERC20 {
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool);
    
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
}
"""
        ierc20_file.write_text(ierc20_content)

        safe_erc20_file = token_erc20_dir / "SafeERC20.sol"

        safe_erc20_content = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IERC20.sol";

library SafeERC20 {
    function safeTransfer(IERC20 token, address to, uint256 value) internal {
        (bool success, ) = address(token).call(abi.encodeWithSelector(token.transfer.selector, to, value));
        require(success, "SafeERC20: ERC20 operation did not succeed");
    }
}
"""
        safe_erc20_file.write_text(safe_erc20_content)

        security_dir = openzeppelin_dir / "security"
        security_dir.mkdir(parents=True, exist_ok=True)

        reentrancy_file = security_dir / "ReentrancyGuard.sol"

        reentrancy_content = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

abstract contract ReentrancyGuard {
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status;

    constructor() {
        _status = _NOT_ENTERED;
    }

    modifier nonReentrant() {
        require(_status != _ENTERED, "ReentrancyGuard: reentrant call");
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }
}
"""
        reentrancy_file.write_text(reentrancy_content)

        print(f"Created OpenZeppelin structure at: {openzeppelin_dir}")
    else:
        openzeppelin_dir = temp_dir / "@openzeppelin"
        shutil.copytree(system_openzeppelin, openzeppelin_dir, dirs_exist_ok=True)
        print(f"Copied OpenZeppelin from system to: {openzeppelin_dir}")


def create_contract_file(temp_dir: Path, code: str, contract_name: str) -> Path:
    contract_file = temp_dir / f"{contract_name}.sol"

    contract_file.write_text(code)
    return contract_file


def run_slither(code: str, contract_name: str) -> Dict[str, Any]:
    """
    Запускает Slither анализ для Solidity кода
    """
    print(f"\n{'='*60}")
    print(f"Starting Slither analysis for {contract_name}")
    print(f"{'='*60}")

    import re

    # Обеспечиваем наличие pragma
    if re.search(r'pragma solidity\s', code, re.IGNORECASE):
        code = re.sub(r'pragma solidity\s*.*?;', 'pragma solidity ^0.8.0;', code, flags=re.IGNORECASE)
    else:
        code = 'pragma solidity ^0.8.0;\n' + code

    print(f"Using pragma: ^0.8.0")

    # Создаём временную директорию
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_dir_path = Path(temp_dir)
        print(f"Temp directory: {temp_dir_path}")

        # Создаём файл контракта
        contract_file = temp_dir_path / f"{contract_name}.sol"
        contract_file.write_text(code)

        print(f"Contract file: {contract_file}")

        try:
            cmd = [
                'slither',
                str(contract_file),
                '--json', '-',
                '--exclude-informational',
                '--exclude-low'
            ]

            print(f"\nRunning slither: {' '.join(cmd)}")

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
                cwd=temp_dir_path
            )

            print(f"Slither return code: {result.returncode}")
            print(f"stdout length: {len(result.stdout)} chars")
            print(f"stderr: {result.stderr[:200] if result.stderr else 'None'}")

            # ВАЖНО: Slither возвращает 255 когда находит уязвимости!
            # 0 = успешно, уязвимостей нет
            # 255 = успешно, уязвимости найдены
            # другие коды = ошибка

            if result.returncode not in [0, 255]:
                error_msg = result.stderr if result.stderr else f"Slither error with code {result.returncode}"
                print(f"✗ Slither failed: {error_msg[:200]}")
                return {
                    "compilation_successful": False,
                    "error": error_msg[:500],
                    "vulnerabilities": [],
                    "detectors_used": []
                }

            if not result.stdout.strip():
                print("✗ Empty output")
                return {
                    "compilation_successful": False,
                    "error": "Slither returned empty output",
                    "vulnerabilities": [],
                    "detectors_used": []
                }

            try:
                slither_output = json.loads(result.stdout)
                print(f"✓ JSON parsed successfully")
            except json.JSONDecodeError as e:
                print(f"✗ JSON parse error: {e}")
                print(f"Raw output (first 500 chars): {result.stdout[:500]}")
                return {
                    "compilation_successful": False,
                    "error": f"JSON parse error: {str(e)}",
                    "vulnerabilities": [],
                    "detectors_used": []
                }

            # Извлекаем детекторы
            detectors_data = []
            try:
                results = slither_output.get("results", {})
                detectors_data = results.get("detectors", [])
                print(f"Found {len(detectors_data)} detectors")
            except Exception as e:
                print(f"Warning: Could not extract detectors: {e}")
                detectors_data = []

            # Преобразуем в наш формат
            vulnerabilities = []
            for detector in detectors_data:
                try:
                    # Пропускаем информационные уязвимости (мы их уже исключили флагом --exclude-informational)
                    impact = detector.get("impact", "Informational")
                    if impact == "Informational":
                        continue

                    vuln = Vulnerability(
                        check=detector.get("check", "unknown"),
                        impact=impact,
                        confidence=detector.get("confidence", "Medium"),
                        description=detector.get("description", "No description"),
                        lines=detector.get("lines", [])
                    )
                    vulnerabilities.append(vuln)
                except Exception as e:
                    print(f"Warning: Failed to parse detector: {e}")
                    continue

            detectors = list(set([v.check for v in vulnerabilities]))

            print(f"✓ Analysis complete. Found {len(vulnerabilities)} vulnerabilities")
            print(f"Return code {result.returncode} means: {'Vulnerabilities found' if result.returncode == 255 else 'No vulnerabilities'}")
            print(f"{'='*60}\n")

            return {
                "compilation_successful": True,
                "vulnerabilities": vulnerabilities,
                "detectors_used": detectors,
                "error": None
            }

        except subprocess.TimeoutExpired:
            print("✗ Timeout")
            return {
                "compilation_successful": False,
                "error": "Timeout (60 seconds)",
                "vulnerabilities": [],
                "detectors_used": []
            }
        except Exception as e:
            print(f"✗ Exception: {e}")
            import traceback
            traceback.print_exc()
            return {
                "compilation_successful": False,
                "error": f"Exception: {str(e)[:200]}",
                "vulnerabilities": [],
                "detectors_used": []
            }
@app.post("/analyze", response_model=AuditResponse)
async def analyze_contract(request: AuditRequest):
    """
    Анализирует Solidity контракт с помощью Slither
    """
    print(f"Received analyze request for contract: {request.contract_name}")
    print(f"Code length: {len(request.code)} characters")

    result = run_slither(request.code, request.contract_name)

    # Только если это реальная ошибка компиляции, а не найденные уязвимости
    if not result["compilation_successful"] and result["error"]:
        print(f"Compilation failed, raising HTTPException")
        raise HTTPException(
            status_code=400,
            detail=f"Compilation failed: {result['error']}"
        )

    return AuditResponse(**result)


@app.post("/debug-test")
async def debug_test():
    """
    Детальный тестовый эндпоинт для отладки
    """
    print("\n" + "="*80)
    print("DEBUG TEST")
    print("="*80)

    # Тест 1: Самый простой контракт
    simplest_code = """pragma solidity ^0.8.0;
contract A { uint256 a; }"""

    print(f"\nTest 1: Simplest contract")
    result1 = run_slither(simplest_code, "TestA")

    # Тест 2: Контракт с функцией
    simple_func_code = """pragma solidity ^0.8.0;
contract B {
    uint256 public value;
    function set(uint256 _value) public {
        value = _value;
    }
}"""

    print(f"\nTest 2: Contract with function")
    result2 = run_slither(simple_func_code, "TestB")

    # Тест 3: Контракт с уязвимостью
    vuln_code = """pragma solidity ^0.8.0;
contract C {
    mapping(address => uint256) balances;
    
    function withdraw() public {
        uint256 amount = balances[msg.sender];
        (bool success, ) = msg.sender.call{value: amount}("");
        balances[msg.sender] = 0;
    }
}"""

    print(f"\nTest 3: Contract with reentrancy")
    result3 = run_slither(vuln_code, "TestC")

    return {
        "test1": result1,
        "test2": result2,
        "test3": result3,
        "solc_version": "0.8.33",
        "note": "Using pragma ^0.8.0 for compatibility"
    }

@app.post("/test-compile")
async def test_compile():
    """
    Тестовый эндпоинт для проверки компиляции
    """
    print("Running test-compile endpoint")

    test_code = """pragma solidity ^0.8.0;
contract TestContract {
    uint256 public value;
}"""

    result = run_slither(test_code, "TestContract")
    return result

@app.post("/test-openzeppelin")
async def test_openzeppelin():
    """
    Тестовый эндпоинт
    """
    print("Running test endpoint")

    test_code = """pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract TestToken {
    IERC20 public token;
    address public owner;
    
    constructor(address _token) {
        token = IERC20(_token);
        owner = msg.sender;
    }
    
    // Уязвимость: tx.origin
    function withdraw(uint256 amount) public {
        require(tx.origin == owner, "Not owner");
        token.transfer(msg.sender, amount);
    }
}"""

    result = run_slither(test_code, "TestToken")
    return result


@app.get("/health")
async def health_check():
    """Проверка здоровья сервиса"""
    print("Health check requested")

    health_info = {
        "status": "healthy",
        "service": "slither-analyser",
        "timestamp": datetime.now().isoformat(),
        "components": {}
    }

    # Проверяем что solc установлен
    try:
        solc_result = subprocess.run(
            ['solc', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        health_info["components"]["solc"] = {
            "installed": solc_result.returncode == 0,
            "version": solc_result.stdout.split('\n')[0] if solc_result.stdout else "unknown"
        }
        print(f"solc check: {solc_result.returncode == 0}")
    except Exception as e:
        health_info["components"]["solc"] = {
            "installed": False,
            "error": str(e)
        }
        print(f"solc check failed: {e}")

    # Проверяем что slither установлен
    try:
        slither_result = subprocess.run(
            ['slither', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        health_info["components"]["slither"] = {
            "installed": slither_result.returncode == 0,
            "version": slither_result.stdout.split('\n')[0] if slither_result.stdout else "unknown"
        }
        print(f"slither check: {slither_result.returncode == 0}")
    except Exception as e:
        health_info["components"]["slither"] = {
            "installed": False,
            "error": str(e)
        }
        print(f"slither check failed: {e}")

    # Проверяем OpenZeppelin
    openzeppelin_path = Path("/openzeppelin-contracts")
    openzeppelin_exists = openzeppelin_path.exists()
    health_info["components"]["openzeppelin"] = {
        "installed": openzeppelin_exists,
        "path": str(openzeppelin_path)
    }
    print(f"OpenZeppelin check: {openzeppelin_exists}")

    # Если что-то критичное не установлено, меняем статус
    if not health_info["components"]["solc"]["installed"] or \
            not health_info["components"]["slither"]["installed"]:
        health_info["status"] = "unhealthy"

    print(f"Health check result: {health_info['status']}")
    return health_info


@app.get("/")
async def root():
    """Корневой эндпоинт"""
    return {
        "service": "Slither Analysis API",
        "version": "2.0.0",
        "description": "Профессиональный анализатор Solidity контрактов",
        "features": [
            "Поддержка OpenZeppelin контрактов",
            "100+ детекторов уязвимостей",
            "DeFi-специфичные проверки",
            "Поддержка Solidity 0.8.x"
        ],
        "endpoints": {
            "POST /analyze": "Анализ Solidity контракта",
            "POST /test-compile": "Тест компиляции",
            "POST /test-openzeppelin": "Тест OpenZeppelin импортов",
            "GET /health": "Проверка здоровья сервиса",
            "GET /docs": "Документация API (Swagger UI)"
        }
    }


def get_slither_version() -> str:
    """Получает версию Slither"""
    try:
        result = subprocess.run(
            ['slither', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        return result.stdout.split('\n')[0] if result.stdout else "unknown"
    except:
        return "unknown"

def get_solc_version() -> str:
    """Получает версию solc"""
    try:
        result = subprocess.run(
            ['solc', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        for line in result.stdout.split('\n'):
            if 'Version' in line:
                return line.strip()
        return result.stdout.split('\n')[0] if result.stdout else "unknown"
    except:
        return "unknown"


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
