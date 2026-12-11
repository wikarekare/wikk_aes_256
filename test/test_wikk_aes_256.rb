#!/usr/local/bin/ruby
require "minitest/autorun"
require 'digest/sha2'
require_relative '../lib/wikk_aes_256.rb'

class TestWikkAES256 < Minitest::Test
  #  '*********** test_key_and_iv_generation => calls to gen_key and gen_iv also work *********************'
  def test_key_and_iv_generation
    key,iv = WIKK::AES_256.gen_key_iv_to_s
    # not much to test. These are random numbers
    assert_instance_of String, key
    assert_instance_of String, iv
  end

  # "*********** test_instance_lvl_encryption/decryption File.read *********************"
  def test_instance_lvl_encryption_file_read
    aes2 = WIKK::AES_256.new
    filename = __dir__ + '/data/testfile.txt'
    et = nil
    et = aes2.cipher_to_s(File.read(filename))
    File.write(filename + '-efr.out', et)
    txt = aes2.decrypt(et, true)
    File.write(filename + '-fr.out', txt)
    orig_txt = File.read(filename)
    orig_txt_d = Digest::SHA256.hexdigest(orig_txt)
    txt_d = Digest::SHA256.hexdigest(txt)
    assert_equal orig_txt_d, txt_d
  end

  # "*********** test_instance_lvl_encryption/decryption *********************"
  def test_instance_lvl_encryption
    aes2 = WIKK::AES_256.new
    filename = __dir__ + '/data/testfile.txt'
    et = nil
    File.open(filename, 'r') do |fd|
      et = aes2.cipher_to_s(fd)
    end
    txt = aes2.decrypt(et, true)
    File.write(filename + '-i.out', txt)
    orig_txt = File.read(filename)
    orig_txt_d = Digest::SHA256.hexdigest(orig_txt)
    txt_d = Digest::SHA256.hexdigest(txt)
    assert_equal orig_txt_d, txt_d
  end

  # '*********** test_class_lvl_encryption/decyption => instance level calls work too *********************'
  def test_class_lvl_encryption
    filename = __dir__ + '/data/testfile.txt'
    et, key, iv = nil
    File.open(filename, 'r') do |fd|
      et, key, iv = WIKK::AES_256.cipher_to_s(fd)
    end
    txt = WIKK::AES_256.decrypt(et, true, key, iv)
    File.write(filename + '-c.out', txt)
    orig_txt = File.read(filename)
    orig_txt_d = Digest::SHA256.hexdigest(orig_txt)
    txt_d = Digest::SHA256.hexdigest(txt)
    assert_equal orig_txt_d, txt_d
  end

  # '*********** nil key, with string *********************'
  def test_nil_key_argument
    aes2 = WIKK::AES_256.new(nil, 'cxpzz9BMCOvyqfyngashHA==')
    test_str = 'this is a test string'
    et = aes2.cipher_to_s(test_str)
    txt = aes2.decrypt(et, true)
    assert_equal test_str, txt
  end

  # '*********** nil iv, with string *********************'
  def test_nil_iv_argument
    aes2 = WIKK::AES_256.new('kzyE95G6OTkvteywPkhvP0Y9RhM8tZxQMnCOTH7LXrA=', nil)
    test_str = 'this is another test string'
    et = aes2.cipher_to_s(test_str)
    txt = aes2.decrypt(et, true)
    assert_equal test_str, txt
  end

  # '*********** nil with string *********************'
  def test_nil_arguments
    aes2 = WIKK::AES_256.new(nil, nil)
    test_str = 'this is yet another test string'
    et = aes2.cipher_to_s(test_str)
    txt = aes2.decrypt(et, true)
    assert_equal test_str, txt
  end
end
