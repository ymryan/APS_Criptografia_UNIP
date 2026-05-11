# =============================================================================
# CIFRA DE VIGENÈRE – Implementação em Python
# Disciplina: Introdução à Programação Estruturada (IPE)
# Curso: Ciência da Computação – 1º/2º Semestre – 2025
# =============================================================================

import os

MAX_CHARS = 128

def limpar_tela():
    """Limpa o terminal."""
    os.system('cls' if os.name == 'nt' else 'clear')

def validar_mensagem(msg):
    """
    Valida a mensagem de entrada.
    Retorna (True, msg) se válida, ou (False, erro) se inválida.
    """
    if not msg:
        return False, "A mensagem não pode ser vazia."
    if len(msg) > MAX_CHARS:
        return False, f"A mensagem excede {MAX_CHARS} caracteres ({len(msg)} fornecidos)."
    return True, msg

def validar_chave(chave):
    """
    Valida a chave criptográfica.
    Retorna (True, chave_upper) se válida, ou (False, erro) se inválida.
    """
    if not chave:
        return False, "A chave não pode ser vazia."
    if not chave.isalpha():
        return False, "A chave deve conter apenas letras (sem espaços, números ou símbolos)."
    return True, chave.upper()

def normalizar_chave(chave, tamanho):
    """
    Expande ou repete a chave para que seu comprimento
    seja igual ao tamanho fornecido.
    """
    chave_normalizada = ""
    idx = 0
    for _ in range(tamanho):
        chave_normalizada += chave[idx % len(chave)]
        idx += 1
    return chave_normalizada

def cifrar_vigenere(texto, chave):
    """
    Cifra o texto usando a Cifra de Vigenère.
    Preserva maiúsculas/minúsculas e caracteres não-alfabéticos.
    """
    resultado = []
    chave_upper = chave.upper()
    idx_chave = 0  # Índice separado para letras da chave

    for char in texto:
        if char.isalpha():
            # Determina a base (A ou a) conforme o case
            base = ord('A') if char.isupper() else ord('a')
            p = ord(char.upper()) - ord('A')                              # Valor do plaintext (0-25)
            k = ord(chave_upper[idx_chave % len(chave_upper)]) - ord('A')  # Valor da chave (0-25)
            c = (p + k) % 26                                              # Fórmula de cifragem
            char_cifrado = chr(c + base)                                  # Preserva o case original
            resultado.append(char_cifrado)
            idx_chave += 1
        else:
            resultado.append(char)  # Não-alfabéticos passam sem alteração

    return ''.join(resultado)

def decifrar_vigenere(texto, chave):
    """
    Decifra o texto usando a Cifra de Vigenère.
    Preserva maiúsculas/minúsculas e caracteres não-alfabéticos.
    """
    resultado = []
    chave_upper = chave.upper()
    idx_chave = 0

    for char in texto:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            c = ord(char.upper()) - ord('A')                              # Valor do ciphertext (0-25)
            k = ord(chave_upper[idx_chave % len(chave_upper)]) - ord('A')  # Valor da chave (0-25)
            p = (c - k + 26) % 26                                         # Fórmula de decifragem
            char_decifrado = chr(p + base)                                 # Preserva o case original
            resultado.append(char_decifrado)
            idx_chave += 1
        else:
            resultado.append(char)

    return ''.join(resultado)

def mostrar_processo(texto, chave, resultado, modo="cifrar"):
    """
    Exibe o processo de cifragem/decifragem letra a letra.
    """
    chave_upper = chave.upper()
    print("\n" + "="*65)
    print(f"  PROCESSO DETALHADO – {'CIFRAGEM' if modo == 'cifrar' else 'DECIFRAGEM'}")
    print("="*65)
    print(f"  {'Pos':<5} {'Orig':<6} {'Chave':<7} {'P':<5} {'K':<5} {'Res':<6} {'Saída':<5}")
    print("-"*65)

    idx_chave = 0
    for i, char in enumerate(texto):
        if char.isalpha():
            k_char = chave_upper[idx_chave % len(chave_upper)]
            p = ord(char.upper()) - ord('A')
            k = ord(k_char) - ord('A')
            if modo == "cifrar":
                res = (p + k) % 26
            else:
                res = (p - k + 26) % 26
            saida = resultado[i]
            print(f"  {i+1:<5} {char:<6} {k_char:<7} {p:<5} {k:<5} {res:<6} {saida:<5}")
            idx_chave += 1
        else:
            print(f"  {i+1:<5} {char:<6} {'---':<7} {'---':<5} {'---':<5} {'---':<6} {char:<5}")

    print("="*65)

def menu():
    """Interface principal de menu do programa."""
    while True:
        limpar_tela()
        print("╔══════════════════════════════════════════════════════════╗")
        print("║           CIFRA DE VIGENÈRE – CRIPTOGRAFADOR            ║")
        print("║        Ciência da Computação – IPE – 2025               ║")
        print("╠══════════════════════════════════════════════════════════╣")
        print("║  [1] Cifrar mensagem                                    ║")
        print("║  [2] Decifrar mensagem                                  ║")
        print("║  [3] Sair                                               ║")
        print("╚══════════════════════════════════════════════════════════╝")
        opcao = input("\n  Escolha uma opção: ").strip()

        if opcao == "3":
            print("\n  Encerrando o programa. Até logo!")
            break
        elif opcao in ("1", "2"):
            modo = "cifrar" if opcao == "1" else "decifrar"
            acao = "CIFRAR" if modo == "cifrar" else "DECIFRAR"
            print(f"\n  ── {acao} MENSAGEM ──────────────────────────────────────")

            # Leitura e validação da mensagem
            while True:
                msg = input(f"  Digite a mensagem (máx. {MAX_CHARS} chars): ")
                valida, resultado_val = validar_mensagem(msg)
                if valida:
                    break
                print(f"  ERRO: {resultado_val}")

            # Leitura e validação da chave
            while True:
                chave = input("  Digite a chave (somente letras): ")
                valida, resultado_val = validar_chave(chave)
                if valida:
                    chave = resultado_val
                    break
                print(f"  ERRO: {resultado_val}")

            # Processamento
            if modo == "cifrar":
                resultado = cifrar_vigenere(msg, chave)
                print(f"\n  Mensagem original : {msg}")
                print(f"  Chave utilizada   : {chave}")
                print(f"  Texto cifrado     : {resultado}")
            else:
                resultado = decifrar_vigenere(msg, chave)
                print(f"\n  Texto cifrado     : {msg}")
                print(f"  Chave utilizada   : {chave}")
                print(f"  Mensagem original : {resultado}")

            # Opção de ver processo detalhado
            ver = input("\n  Deseja ver o processo detalhado? (s/n): ").strip().lower()
            if ver == 's':
                mostrar_processo(msg, chave, resultado, modo)
        else:
            print("  Opção inválida. Pressione Enter para tentar novamente.")

        input("\n  Pressione Enter para continuar...")

def main():
    """Ponto de entrada do programa."""
    menu()

if __name__ == "__main__":
    main()
