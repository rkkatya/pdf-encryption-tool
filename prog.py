import pikepdf
import itertools
import string
import time
import warnings

warnings.filterwarnings("ignore", category=UserWarning)

def encrypt_pdf_single(input_pdf, output_pdf, password, algorithm='AES256'):
    try:
        pdf = pikepdf.Pdf.open(input_pdf)
        
        if algorithm == 'RC4_128':
            r_value = 4
        elif algorithm == 'AES128':
            r_value = 5
        elif algorithm == 'AES256':
            r_value = 6
        else:
            raise ValueError(f"Неподдерживаемый алгоритм: {algorithm}")
        
        start_time = time.time()
        
        # для всех алгоритмов полные разрешения
        permissions = pikepdf.Permissions(
            extract=True,
            print_lowres=True,
            print_highres=True,
            modify_annotation=True,
            modify_assembly=True,
            modify_form=True,
            modify_other=True,
            accessibility=True
        )
        
        pdf.save(
            output_pdf,
            encryption=pikepdf.Encryption(
                user=password,
                owner=password,
                allow=permissions,
                R=r_value,
                metadata=True
            )
        )
        
        end_time = time.time()
        encryption_time = end_time - start_time
        
        return True, encryption_time, f"PDF успешно зашифрован с алгоритмом {algorithm}"
        
    except FileNotFoundError:
        return False, 0, f"Файл не найден: {input_pdf}"
    except pikepdf.PdfError as e:
        return False, 0, f"Ошибка PDF: {e}"
    except Exception as e:
        return False, 0, f"Ошибка при шифровании: {str(e)}"

def encrypt_pdf_all_algorithms(input_pdf, base_output_name, password):
    algorithms = ['RC4_128', 'AES128', 'AES256']
    results = []
    
    for algorithm in algorithms:
        output_pdf = f"{base_output_name}_{algorithm}.pdf"
        
        success, enc_time, message = encrypt_pdf_single(input_pdf, output_pdf, password, algorithm)
        
        if success:
            decrypt_success, decrypt_time, decrypt_msg = decrypt_pdf(output_pdf, password)
            
            results.append({
                'algorithm': algorithm,
                'encryption_time': enc_time,
                'decryption_time': decrypt_time if decrypt_success else 0,
                'encrypt_success': success,
                'decrypt_success': decrypt_success,
                'output_file': output_pdf,
                'message': message,
                'decrypt_message': decrypt_msg
            })
        else:
            results.append({
                'algorithm': algorithm,
                'encryption_time': 0,
                'decryption_time': 0,
                'encrypt_success': False,
                'decrypt_success': False,
                'output_file': "",
                'message': message,
                'decrypt_message': "Не выполнено"
            })
    
    print(f"{'Алгоритм':<12} {'Шифр (с)':<12} {'Расшифр (с)':<12} {'Статус шифр':<15} {'Статус расшифр':<15}")
    print("-" * 80)
    
    for result in results:
        algo = result['algorithm']
        enc_time = f"{result['encryption_time']:.4f}" if result['encryption_time'] > 0 else "ОШИБКА"
        dec_time = f"{result['decryption_time']:.4f}" if result['decryption_time'] > 0 else "ОШИБКА"
        enc_status = "Успех" if result['encrypt_success'] else "Ошибка"
        dec_status = "Успех" if result['decrypt_success'] else "Ошибка"
        
        print(f"{algo:<12} {enc_time:<12} {dec_time:<12} {enc_status:<15} {dec_status:<15}")
    
    successful_results = [r for r in results if r['encrypt_success'] and r['decrypt_success']]
    
    if successful_results:
        fastest_enc = min(successful_results, key=lambda x: x['encryption_time'])
        fastest_dec = min(successful_results, key=lambda x: x['decryption_time'])
        slowest_enc = max(successful_results, key=lambda x: x['encryption_time'])
        slowest_dec = max(successful_results, key=lambda x: x['decryption_time'])
        
        print(f"\nСамый быстрый алгоритм шифрования: {fastest_enc['algorithm']} ({fastest_enc['encryption_time']:.4f} сек)")
        print(f"Самый быстрый алгоритм расшифровки: {fastest_dec['algorithm']} ({fastest_dec['decryption_time']:.4f} сек)")
        print(f"Самый медленный алгоритм шифрования: {slowest_enc['algorithm']} ({slowest_enc['encryption_time']:.4f} сек)")
        print(f"Самый медленный алгоритм расшифровки: {slowest_dec['algorithm']} ({slowest_dec['decryption_time']:.4f} сек)")
    
    return results

def decrypt_pdf(encrypted_pdf, password):
    try:
        start_time = time.time()
        
        pdf = pikepdf.Pdf.open(encrypted_pdf, password=password)
        
        _ = pdf.pages[0] if pdf.pages else None
        
        end_time = time.time()
        decryption_time = end_time - start_time
        
        try:
            encrypt_info = pdf.trailer['/Encrypt']
            r_value = encrypt_info['/R'] if '/R' in encrypt_info else 'Unknown'
            
            algorithm = "Неизвестно"
            if r_value == 4:
                algorithm = "RC4_128"
            elif r_value == 5:
                algorithm = "AES128"
            elif r_value == 6:
                algorithm = "AES256"
                
            print(f"Алгоритм шифрования файла: {algorithm} (R={r_value})")
            
        except:
            algorithm = "Неизвестно"
        
        return True, decryption_time, f"PDF успешно расшифрован за {decryption_time:.4f} секунд"
        
    except pikepdf.PasswordError:
        return False, 0, "Неверный пароль"
    except FileNotFoundError:
        return False, 0, f"Файл не найден: {encrypted_pdf}"
    except Exception as e:
        return False, 0, f"Ошибка при расшифровке: {str(e)}"

def get_charset(type_char):
    if type_char == 'a':
        return string.ascii_letters + string.digits
    elif type_char == 'd':
        return string.digits
    elif type_char == 'l':
        return string.ascii_lowercase
    elif type_char == 'u':
        return string.ascii_uppercase
    elif type_char == 's':
        return string.punctuation
    elif type_char == 'all':
        return string.ascii_letters + string.digits + string.punctuation
    else:
        return type_char

def crack_pdf_by_mask(encrypted_pdf, mask, target_password=None):

    start_time = time.time()
    attempts = 0
    found_password = None
    
    # преобразование маски в наборы символов
    charsets = []
    for char_type in mask:
        charset = get_charset(char_type)
        charsets.append(charset)
    
    # вычисление общего количества комбинаций
    total_combinations = 1
    for charset in charsets:
        total_combinations *= len(charset)
    
    print(f"\nМаска пароля: {''.join(mask)}")
    print(f"Длина пароля: {len(mask)}")
    print(f"Общее количество комбинаций: {total_combinations:,}")
    
    # расшифровка типов символов для отображения
    type_descriptions = {
        'a': 'буквы+цифры',
        'd': 'цифры',
        'l': 'строчные буквы',
        'u': 'заглавные буквы',
        's': 'спецсимволы',
        'all': 'все символы'
    }
    
    print("\nТипы символов по позициям:")
    for i, char_type in enumerate(mask, 1):
        desc = type_descriptions.get(char_type, 'неизвестно')
        print(f"  Позиция {i}: {char_type} ({desc})")
    
    print("\nНачинается перебор...")
    
    last_print_time = time.time()
    
    try:
        # генерация всех комбинаций для заданной маски
        for candidate in itertools.product(*charsets):
            password = ''.join(candidate)
            attempts += 1
            
            try:
                # попытка открыть PDF с текущим паролем
                pikepdf.Pdf.open(encrypted_pdf, password=password)
                end_time = time.time()
                total_time = end_time - start_time
                found_password = password
                
                print(f"\nПАРОЛЬ НАЙДЕН!")
                print(f"Пароль: {password}")
                print(f"Попыток: {attempts:,}")
                print(f"Общее время: {total_time:.2f} секунд")
                print(f"Скорость: {attempts/total_time:.2f} паролей/секунду")
                
                if target_password:
                    if password == target_password:
                        print("Найденный пароль совпадает с целевым!")
                    else:
                        print("Найденный пароль НЕ совпадает с целевым!")
                
                return password, attempts, total_time
                
            except pikepdf.PasswordError:
                pass
            
            # вывод прогресса каждую секунду или каждые 10000 попыток
            current_time = time.time()
            if attempts % 10000 == 0 or current_time - last_print_time >= 1:
                elapsed = current_time - start_time
                speed = attempts / elapsed if elapsed > 0 else 0
                
                if total_combinations > 0 and speed > 0:
                    remaining = total_combinations - attempts
                    if remaining > 0:
                        time_remaining = remaining / speed
                        
                        if time_remaining > 86400:
                            eta = f"{time_remaining/86400:.1f} дней"
                        elif time_remaining > 3600:
                            eta = f"{time_remaining/3600:.1f} часов"
                        elif time_remaining > 60:
                            eta = f"{time_remaining/60:.1f} минут"
                        else:
                            eta = f"{time_remaining:.0f} секунд"
                        
                        progress = (attempts / total_combinations) * 100
                        print(f"Попыток: {attempts:,} ({progress:.2f}%) | Скорость: {speed:.0f}/сек | Осталось: {eta}", end='\r')
                
                last_print_time = current_time
    
    except KeyboardInterrupt:
        print(f"\nВзлом прерван пользователем.")
    
    end_time = time.time()
    total_time = end_time - start_time
    
    print(f"\nПароль не найден в пределах заданных параметров.")
    print(f"Всего попыток: {attempts:,}")
    print(f"Общее время: {total_time:.2f} секунд")
    print(f"Средняя скорость: {attempts/total_time:.2f} попыток/секунду")
    
    if total_combinations > 0:
        coverage = (attempts / total_combinations) * 100
        print(f"Проверено комбинаций: {coverage:.2f}% от всех возможных")
    
    return None, attempts, total_time

def main():    
    while True:
        print("\nГЛАВНОЕ МЕНЮ")
        print("1. Зашифровать PDF одним алгоритмом")
        print("2. Протестировать все алгоритмы шифрования")
        print("3. Расшифровать PDF")
        print("4. Взломать PDF (Bruteforce по маске)")
        print("5. Выйти")
        
        choice = input("\nВыберите опцию (1-5): ").strip()
        
        if choice == '1':
            input_pdf = input("Введите путь к исходному PDF: ").strip()
            if not input_pdf:
                print("Ошибка: Путь не может быть пустым!")
                continue
                
            output_pdf = input("Введите путь для зашифрованного PDF: ").strip()
            if not output_pdf:
                print("Ошибка: Выходной путь не может быть пустым!")
                continue
            
            password = input("Введите пароль для шифрования: ").strip()
            if not password:
                print("Ошибка: Пароль не может быть пустым!")
                continue
            
            print("\nВыберите алгоритм шифрования:")
            print("1. RC4 128-bit")
            print("2. AES-128")
            print("3. AES-256")
            
            alg_choice = input("Введите номер алгоритма (1-3): ").strip()
            
            algorithms = {
                '1': 'RC4_128',
                '2': 'AES128',
                '3': 'AES256'
            }
            
            if alg_choice not in algorithms:
                print("Ошибка: Неверный выбор алгоритма!")
                continue
            
            algorithm = algorithms[alg_choice]
            
            success, enc_time, message = encrypt_pdf_single(input_pdf, output_pdf, password, algorithm)
            
            if success:
                print(f"\n{message}")
                print(f"   Пароль: {password}")
                print(f"   Алгоритм: {algorithm}")
                print(f"   Время: {enc_time:.4f} секунд")
            else:
                print(f"\n{message}")
        
        elif choice == '2':
            input_pdf = input("\nВведите путь к исходному PDF: ").strip()
            if not input_pdf:
                print("Ошибка: Путь не может быть пустым!")
                continue
                
            base_output = input("Введите базовое имя для выходных файлов (без расширения): ").strip()
            if not base_output:
                base_output = "encrypted_test"
                
            password = input("Введите пароль для шифрования: ").strip()
            if not password:
                print("Ошибка: Пароль не может быть пустым!")
                continue
            
            encrypt_pdf_all_algorithms(input_pdf, base_output, password)
        
        elif choice == '3':
            encrypted_pdf = input("Введите путь к зашифрованному PDF: ").strip()
            if not encrypted_pdf:
                print("Ошибка: Путь не может быть пустым!")
                continue
                
            password = input("Введите пароль для расшифровки: ").strip()
            if not password:
                print("Ошибка: Пароль не может быть пустым!")
                continue
            
            success, dec_time, message = decrypt_pdf(encrypted_pdf, password)
            
            if success:
                print(f"\n{message}")
                print(f"   Время расшифровки: {dec_time:.4f} секунд")
            else:
                print(f"\n{message}")
        
        elif choice == '4':
            encrypted_pdf = input("\nВведите путь к зашифрованному PDF: ").strip()
            if not encrypted_pdf:
                print("Ошибка: Путь не может быть пустым!")
                continue
            
            # запрос длины пароля
            try:
                length = int(input("\nВведите длину пароля: ").strip())
                if length <= 0:
                    print("Ошибка: Длина должна быть положительным числом!")
                    continue
            except ValueError:
                print("Ошибка: Введите целое число для длины!")
                continue
            
            print("\nВыберите тип символов для каждой позиции пароля:")
            print("a: буквы и цифры (A-Z, a-z, 0-9)")
            print("d: только цифры (0-9)")
            print("l: строчные буквы (a-z)")
            print("u: заглавные буквы (A-Z)")
            print("s: специальные символы (!@#$%^&*() и т.д.)")
            print("all: все возможные символы")
            
            # создание маски на основе выбора пользователя
            mask = []
            for i in range(1, length + 1):
                while True:
                    char_type = input(f"\nПозиция {i}/{length}. Выберите тип символа (a/d/l/u/s/all): ").strip().lower()
                    if char_type in ['a', 'd', 'l', 'u', 's', 'all']:
                        mask.append(char_type)
                        break
                    else:
                        print("Ошибка: выберите один из вариантов: a, d, l, u, s, all")
            
            target_password = input("\nОжидаемый пароль (для проверки, опционально): ").strip() or None
            
            print(f"\nНачинаем bruteforce атаку по маске...")
            print(f"Длина пароля: {length}")
            print(f"Маска: {''.join(mask)}")
            
            crack_pdf_by_mask(encrypted_pdf, mask, target_password)
        
        elif choice == '5':
            print("Выход")
            break
        
        else:
            print("Ошибка: Неверный выбор")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nПрограмма прервана пользователем.")
    except Exception as e:
        print(f"\nКритическая ошибка: {e}")